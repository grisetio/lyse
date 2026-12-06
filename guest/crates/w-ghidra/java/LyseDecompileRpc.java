// lyse T3 decompile server: line-delimited JSON-RPC 2.0 over stdin/stdout.
//
// Clean-room (lyse ARCHITECTURE.md section 8.3, component 6). Written only from
// the public Ghidra 12.2 JavaDoc for GhidraScript, FlatProgramAPI,
// DecompInterface, DecompileOptions, DecompileResults, the ClangNode family,
// the HighVariable family, PcodeOp, and Varnode, and from the JSON-RPC 2.0
// specification. See ../PROVENANCE.md.
//
// Run as `analyzeHeadless ... -postScript LyseDecompileRpc.java <nonce>`.
//
// Transport
//   Requests arrive one JSON object per line on stdin:
//     {"jsonrpc":"2.0","id":1,"method":"decompile","params":{"entry_va":"0x401000","timeout_s":30}}
//     {"jsonrpc":"2.0","id":2,"method":"shutdown"}
//   Responses and notifications leave one per line on stdout, prefixed with
//   "lyse-rpc <nonce> " because Ghidra's own logger also writes to stdout.
//   The adapter discards every line without that prefix.
//   There is no other channel: this script opens no socket, imports nothing
//   from java.net, and runs under the jvm-decompiler jail on a kernel without
//   CONFIG_INET.
//
// Output
//   A decompile result is {"entry_va":"0x..","tokens":[...],"truncated":bool}.
//   Each token carries only a kind, numbers, addresses, a hash, and, where the
//   Rust adapter needs it for its allowlist lookup or handle hash, a name.
//   Comments are never sent: warning comments become numeric diagnostic codes.
//   String literal text is never sent: only its address and the SHA-256 prefix
//   of its raw bytes. Error responses carry fixed messages only.
//
// @category Lyse

import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import ghidra.app.decompiler.ClangBreak;
import ghidra.app.decompiler.ClangCommentToken;
import ghidra.app.decompiler.ClangFieldToken;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangLabelToken;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangOpToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.ClangTypeToken;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.pcode.HighConstant;
import ghidra.program.model.pcode.HighGlobal;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Symbol;

public class LyseDecompileRpc extends GhidraScript {

    private static final String TAG = "lyse-rpc";
    private static final Pattern NONCE = Pattern.compile("[0-9a-f]{16,64}");

    private static final int MAX_REQUEST_CHARS = 64 * 1024;
    /** One below lyse_proto::wire::MAX_TOKENS_PER_STREAM. */
    private static final int MAX_TOKENS = 65535;
    /** Stay under the adapter's 64 MiB line cap. */
    private static final int MAX_RESULT_CHARS = 48 * 1024 * 1024;
    private static final int MAX_STRING_BYTES = 1024 * 1024;
    private static final int DEFAULT_TIMEOUT_S = 30;
    private static final int MAX_TIMEOUT_S = 3600;

    // JSON-RPC error codes. Mirrors w_ghidra::rpc::code.
    private static final int PARSE_ERROR = -32700;
    private static final int INVALID_REQUEST = -32600;
    private static final int METHOD_NOT_FOUND = -32601;
    private static final int INVALID_PARAMS = -32602;
    private static final int DECOMPILE_FAILED = -32000;
    private static final int DECOMPILE_TIMEOUT = -32001;
    private static final int FUNCTION_NOT_FOUND = -32002;
    private static final int RESULT_TOO_LARGE = -32003;

    // Diagnostic codes. Mirrors lyse_proto::token::DiagCode.
    private static final int DIAG_UNRESOLVED_INDIRECT_CALL = 1;
    private static final int DIAG_UNRESOLVED_JUMP_TABLE = 2;
    private static final int DIAG_STACK_FRAME_INCOMPLETE = 3;
    private static final int DIAG_TYPE_INFERENCE_FALLBACK = 4;
    private static final int DIAG_NON_RETURNING_CALL = 8;
    private static final int DIAG_TAIL_CALL_DETECTED = 9;
    private static final int DIAG_OBFUSCATED_CONTROL_FLOW = 10;
    private static final int DIAG_UNALIGNED_ACCESS = 13;

    private static final Pattern NUMBER = Pattern.compile(
        "-?(0[xX][0-9a-fA-F]+|[0-9]+(\\.[0-9]*)?([eE][-+]?[0-9]+)?)[uUlLfF]*");

    private PrintStream rpcOut;
    private String nonce;
    private DecompInterface decomp;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || !NONCE.matcher(args[0]).matches()) {
            printerr("LyseDecompileRpc: missing or malformed session nonce");
            return;
        }
        nonce = args[0];
        // Write to the process's real stdout, not System.out, which Ghidra may
        // have redirected.
        rpcOut = new PrintStream(new FileOutputStream(FileDescriptor.out), false,
            StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(
            new InputStreamReader(new FileInputStream(FileDescriptor.in), StandardCharsets.UTF_8));

        decomp = openDecompiler();
        if (decomp == null) {
            printerr("LyseDecompileRpc: decompiler failed to open the program");
            return;
        }
        try {
            send("{\"jsonrpc\":\"2.0\",\"method\":\"ready\",\"params\":{\"image_base\":"
                + hex(currentProgram.getImageBase().getOffset())
                + ",\"functions\":" + currentProgram.getFunctionManager().getFunctionCount()
                + "}}");
            String line;
            while ((line = in.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                boolean keepGoing = handle(line);
                // checkError() is true once the adapter has gone away.
                if (!keepGoing || rpcOut.checkError()) {
                    break;
                }
            }
        }
        finally {
            decomp.dispose();
        }
    }

    private DecompInterface openDecompiler() {
        DecompInterface ifc = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        ifc.setOptions(options);
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(true);
        ifc.setSimplificationStyle("decompile");
        if (!ifc.openProgram(currentProgram)) {
            ifc.dispose();
            return null;
        }
        return ifc;
    }

    // ------------------------------------------------------------------
    // Request dispatch
    // ------------------------------------------------------------------

    /** Handle one request line. Returns false after "shutdown". */
    private boolean handle(String line) {
        if (line.length() > MAX_REQUEST_CHARS) {
            replyError(null, INVALID_REQUEST, "request_too_large");
            return true;
        }
        Object parsed;
        try {
            parsed = new MiniJson(line).parseDocument();
        }
        catch (IllegalArgumentException e) {
            replyError(null, PARSE_ERROR, "parse_error");
            return true;
        }
        if (!(parsed instanceof Map<?, ?> request)) {
            replyError(null, INVALID_REQUEST, "invalid_request");
            return true;
        }
        if (!(request.get("id") instanceof Long id)) {
            replyError(null, INVALID_REQUEST, "invalid_request");
            return true;
        }
        Object method = request.get("method");
        if ("shutdown".equals(method)) {
            send("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":null}");
            return false;
        }
        if (!"decompile".equals(method)) {
            replyError(id, METHOD_NOT_FOUND, "method_not_found");
            return true;
        }
        if (!(request.get("params") instanceof Map<?, ?> params)) {
            replyError(id, INVALID_PARAMS, "invalid_params");
            return true;
        }
        Long entry = parseAddress(params.get("entry_va"));
        if (entry == null) {
            replyError(id, INVALID_PARAMS, "invalid_params");
            return true;
        }
        int timeout = DEFAULT_TIMEOUT_S;
        if (params.get("timeout_s") instanceof Long t) {
            timeout = (int) Math.max(1, Math.min(MAX_TIMEOUT_S, t));
        }
        decompile(id, entry, timeout);
        return true;
    }

    private void decompile(long id, long entryVa, int timeoutS) {
        Function func;
        try {
            Address entry = toAddr(entryVa);
            func = getFunctionAt(entry);
            if (func == null) {
                func = createFunctionAt(entry);
            }
        }
        catch (RuntimeException e) {
            func = null;
        }
        if (func == null || func.isExternal()) {
            replyError(id, FUNCTION_NOT_FOUND, "function_not_found");
            return;
        }

        DecompileResults res;
        try {
            res = decomp.decompileFunction(func, timeoutS, monitor);
        }
        catch (RuntimeException e) {
            res = null;
        }
        if (res == null || !res.decompileCompleted() || res.getCCodeMarkup() == null) {
            boolean timedOut = res != null && res.isTimedOut();
            // Start a fresh native decompiler after any failure.
            restartDecompiler();
            if (timedOut) {
                replyError(id, DECOMPILE_TIMEOUT, "timeout");
            }
            else {
                replyError(id, DECOMPILE_FAILED, "decompile_failed");
            }
            return;
        }

        TokenWriter w = new TokenWriter(func);
        w.walk(res.getCCodeMarkup());
        if (w.tooLarge()) {
            replyError(id, RESULT_TOO_LARGE, "result_too_large");
            return;
        }
        StringBuilder sb = new StringBuilder(w.length() + 128);
        sb.append("{\"jsonrpc\":\"2.0\",\"id\":").append(id)
            .append(",\"result\":{\"entry_va\":").append(hex(func.getEntryPoint().getOffset()))
            .append(",\"tokens\":[");
        w.appendTo(sb);
        sb.append("],\"truncated\":").append(w.truncated()).append("}}");
        send(sb.toString());
    }

    private Function createFunctionAt(Address entry) {
        try {
            if (getInstructionAt(entry) == null) {
                disassemble(entry);
            }
            return createFunction(entry, null);
        }
        catch (Exception e) {
            return null;
        }
    }

    private void restartDecompiler() {
        try {
            decomp.dispose();
        }
        catch (RuntimeException e) {
            // Already gone.
        }
        DecompInterface fresh = openDecompiler();
        if (fresh != null) {
            decomp = fresh;
        }
    }

    // ------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------

    private void send(String json) {
        byte[] line = (TAG + " " + nonce + " " + json + "\n").getBytes(StandardCharsets.UTF_8);
        rpcOut.write(line, 0, line.length);
        rpcOut.flush();
    }

    /** Error replies carry fixed messages only, never engine or target text. */
    private void replyError(Long id, int code, String fixedMessage) {
        send("{\"jsonrpc\":\"2.0\",\"id\":" + (id == null ? "null" : id.toString())
            + ",\"error\":{\"code\":" + code + ",\"message\":\"" + fixedMessage + "\"}}");
    }

    private static String hex(long v) {
        return "\"0x" + Long.toHexString(v) + "\"";
    }

    private static Long parseAddress(Object v) {
        if (v instanceof Long l) {
            return l >= 0 ? l : null;
        }
        if (v instanceof String s && (s.startsWith("0x") || s.startsWith("0X"))
            && s.length() > 2 && s.length() <= 18) {
            try {
                return Long.parseUnsignedLong(s.substring(2), 16);
            }
            catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    /** JSON string with every non-ASCII UTF-16 unit escaped. */
    private static void quote(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    // ------------------------------------------------------------------
    // ClangTokenGroup walk
    // ------------------------------------------------------------------

    private final class TokenWriter {
        private final StringBuilder out = new StringBuilder(8192);
        private final Function func;
        private final Map<Long, Integer> symbolIds = new HashMap<>();
        private final IdentityHashMap<HighVariable, Integer> variableIds = new IdentityHashMap<>();
        private final Map<String, Integer> textIds = new HashMap<>();
        private final Set<Integer> diagsSent = new HashSet<>();
        private int count;
        private int nextVar;
        private boolean truncated;

        TokenWriter(Function func) {
            this.func = func;
        }

        boolean truncated() {
            return truncated;
        }

        boolean tooLarge() {
            return out.length() > MAX_RESULT_CHARS;
        }

        int length() {
            return out.length();
        }

        void appendTo(StringBuilder sb) {
            sb.append(out);
        }

        /** Pre-order walk with an explicit stack; nesting depth is unbounded. */
        void walk(ClangNode root) {
            Deque<ClangNode> stack = new ArrayDeque<>();
            stack.push(root);
            while (!stack.isEmpty() && !truncated && !tooLarge()) {
                ClangNode node = stack.pop();
                if (node instanceof ClangToken tok) {
                    token(tok);
                    continue;
                }
                if (node instanceof ClangTokenGroup group) {
                    for (int i = group.numChildren() - 1; i >= 0; i--) {
                        ClangNode child = group.Child(i);
                        if (child != null) {
                            stack.push(child);
                        }
                    }
                }
            }
        }

        private void token(ClangToken tok) {
            if (tok instanceof ClangCommentToken
                || tok.getSyntaxType() == ClangToken.COMMENT_COLOR) {
                commentDiag(tok.getText());
                return;
            }
            if (tok instanceof ClangBreak br) {
                if (begin("br")) {
                    field("i", Math.max(0, br.getIndent()));
                    end();
                }
                return;
            }
            if (tok instanceof ClangFuncNameToken fn) {
                functionName(fn);
            }
            else if (tok instanceof ClangTypeToken tt) {
                type(tt);
            }
            else if (tok instanceof ClangFieldToken ft) {
                fieldRef(ft);
            }
            else if (tok instanceof ClangLabelToken lt) {
                label(lt);
            }
            else if (tok instanceof ClangVariableToken vt) {
                variable(vt);
            }
            else if (tok instanceof ClangOpToken ot) {
                syntax(ot.getText(), unaryHint(ot));
            }
            else {
                // ClangSyntaxToken and any other engine token: keywords,
                // punctuation, spacing. The adapter re-tokenizes the text
                // against closed enums.
                syntax(tok.getText(), false);
            }
        }

        // --- token kinds --------------------------------------------------

        private void syntax(String text, boolean unary) {
            if (text == null || text.isEmpty()) {
                return;
            }
            if (begin("syn")) {
                field("t", text);
                if (unary) {
                    out.append(",\"u\":true");
                }
                end();
            }
        }

        private void functionName(ClangFuncNameToken tok) {
            PcodeOp op = tok.getPcodeOp();
            Address target = null;
            Address site = null;
            if (op != null && op.getNumInputs() > 0
                && (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND)) {
                Varnode in0 = op.getInput(0);
                if (in0 != null && in0.isAddress()) {
                    target = in0.getAddress();
                }
                site = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            }
            else if (op == null && func.getName().equals(tok.getText())) {
                // The function's own name in its prototype.
                target = func.getEntryPoint();
            }
            Function callee = target != null ? getFunctionAt(target) : null;
            reference(callee, target, tok.getText(), site);
        }

        /** Emit a reference to code: fn, ext (import), or an unresolved fn. */
        private void reference(Function f, Address at, String text, Address site) {
            if (f != null && f.isThunk()) {
                Function thunked = f.getThunkedFunction(true);
                if (thunked != null && thunked.isExternal()) {
                    ext(f.getEntryPoint(), importName(thunked));
                    return;
                }
            }
            if (f != null && f.isExternal()) {
                ext(site, importName(f));
                return;
            }
            if (at != null && at.isMemoryAddress() && !at.isExternalAddress()) {
                if (begin("fn")) {
                    addr("a", at);
                    field("n", f != null ? f.getName() : text);
                    end();
                }
                return;
            }
            if (at != null && at.isExternalAddress()) {
                ext(site, text);
                return;
            }
            if (begin("fn")) {
                field("n", text);
                end();
            }
        }

        private void ext(Address at, String name) {
            if (begin("ext")) {
                if (at != null && at.isMemoryAddress()) {
                    addr("a", at);
                }
                if (name != null) {
                    field("n", name);
                }
                end();
            }
        }

        /** The name as imported, before demangling, for the handle hash. */
        private String importName(Function external) {
            ExternalLocation loc = external.getExternalLocation();
            if (loc != null) {
                String original = loc.getOriginalImportedName();
                if (original != null) {
                    return original;
                }
                String label = loc.getLabel();
                if (label != null) {
                    return label;
                }
            }
            return external.getName();
        }

        private void type(ClangTypeToken tok) {
            DataType dt = tok.getDataType();
            int pointers = 0;
            while (dt instanceof Pointer p && p.getDataType() != null && pointers < 16) {
                dt = p.getDataType();
                pointers++;
            }
            if (begin("type")) {
                if (dt == null) {
                    field("n", tok.getText());
                }
                else {
                    field("n", dt.getName());
                    field("tp", dt.getPathName());
                    if (dt instanceof BuiltInDataType) {
                        out.append(",\"bi\":true");
                    }
                    field("sz", Math.max(0, dt.getLength()));
                }
                end();
            }
            for (int i = 0; i < pointers; i++) {
                syntax("*", false);
            }
        }

        private void fieldRef(ClangFieldToken tok) {
            DataType parent = tok.getDataType();
            if (begin("field")) {
                if (parent != null) {
                    field("tp", parent.getPathName());
                }
                field("o", Math.max(0, tok.getOffset()));
                end();
            }
        }

        private void label(ClangLabelToken tok) {
            Address a = tok.getMinAddress();
            if (a != null && begin("label")) {
                addr("a", a);
                end();
            }
        }

        private void variable(ClangVariableToken tok) {
            String text = tok.getText() == null ? "" : tok.getText().trim();
            Varnode vn = tok.getVarnode();
            HighVariable hv = tok.getHighVariable();
            if ((vn != null && vn.isConstant()) || hv instanceof HighConstant) {
                Varnode cv = vn != null ? vn : hv.getRepresentative();
                constant(cv, text);
                return;
            }
            HighSymbol sym = hv != null ? hv.getSymbol() : null;
            if (hv instanceof HighGlobal || (sym != null && sym.isGlobal())) {
                Address a = null;
                if (sym != null && sym.getStorage() != null) {
                    a = sym.getStorage().getMinAddress();
                }
                if (a == null && vn != null) {
                    a = vn.getAddress();
                }
                global(a, text);
                return;
            }
            if (vn != null && vn.getAddress() != null && vn.getAddress().isMemoryAddress()) {
                global(vn.getAddress(), text);
                return;
            }
            local(hv, sym, text);
        }

        private void local(HighVariable hv, HighSymbol sym, String text) {
            Integer idv;
            if (sym != null) {
                idv = symbolIds.computeIfAbsent(sym.getId(), k -> nextVar++);
            }
            else if (hv != null) {
                idv = variableIds.computeIfAbsent(hv, k -> nextVar++);
            }
            else {
                idv = textIds.computeIfAbsent(text, k -> nextVar++);
            }
            if (begin("var")) {
                field("v", idv);
                end();
            }
        }

        private void global(Address a, String text) {
            if (a != null && a.isMemoryAddress()) {
                Function f = getFunctionAt(a);
                if (f != null) {
                    reference(f, a, text, a);
                    return;
                }
            }
            if (begin("glob")) {
                if (a != null && a.isMemoryAddress()) {
                    addr("a", a);
                    Symbol s = getSymbolAt(a);
                    field("n", s != null ? s.getName() : text);
                }
                else {
                    field("n", text);
                }
                end();
            }
        }

        private void constant(Varnode vn, String text) {
            if (text.equals("true") || text.equals("false") || text.equals("NULL")) {
                syntax(text, false);
                return;
            }
            if (isStringLiteral(text)) {
                stringRef(vn);
                return;
            }
            if (NUMBER.matcher(text).matches()) {
                number(vn, text);
                return;
            }
            if (text.startsWith("'") || text.startsWith("L'") || text.startsWith("u'")
                || text.startsWith("U'")) {
                // Character constant: show the value, never the character.
                numberValue(vn != null ? vn.getOffset() : 0, vn, "hex", false);
                return;
            }
            // A symbolic constant: a pointer to code or data, or an equate.
            if (vn != null) {
                Address a = ram(vn.getOffset());
                if (a != null) {
                    Function f = getFunctionAt(a);
                    if (f != null) {
                        reference(f, a, text, a);
                        return;
                    }
                    if (getSymbolAt(a) != null || getDataAt(a) != null) {
                        global(a, text);
                        return;
                    }
                }
                numberValue(vn.getOffset(), vn, "hex", false);
                return;
            }
            syntax(text, false);
        }

        private void number(Varnode vn, String text) {
            boolean neg = text.startsWith("-");
            String body = neg ? text.substring(1) : text;
            boolean hexLit = body.startsWith("0x") || body.startsWith("0X");
            boolean fp = !hexLit && (body.contains(".") || body.contains("e")
                || body.contains("E") || body.endsWith("f") || body.endsWith("F"));
            if (fp) {
                if (begin("num")) {
                    out.append(",\"fp\":true");
                    end();
                }
                return;
            }
            String digits = body.replaceAll("[uUlL]+$", "");
            Long parsed;
            try {
                parsed = hexLit ? Long.parseUnsignedLong(digits.substring(2), 16)
                        : Long.parseUnsignedLong(digits);
            }
            catch (NumberFormatException e) {
                parsed = null;
            }
            if (parsed == null) {
                numberValue(vn != null ? vn.getOffset() : 0, vn, hexLit ? "hex" : "dec", false);
            }
            else {
                numberValue(parsed, vn, hexLit ? "hex" : "dec", neg);
            }
        }

        private void numberValue(long value, Varnode vn, String radix, boolean neg) {
            int width = vn != null ? Math.max(8, Math.min(64, vn.getSize() * 8)) : 64;
            if (begin("num")) {
                out.append(",\"v\":").append(hex(value));
                field("w", width);
                field("r", radix);
                if (neg) {
                    out.append(",\"neg\":true");
                }
                end();
            }
        }

        /** Address and raw-byte hash only; the literal text is never sent. */
        private void stringRef(Varnode vn) {
            Address a = vn != null ? ram(vn.getOffset()) : null;
            if (begin("str")) {
                if (a != null) {
                    addr("a", a);
                    byte[] raw = stringBytes(a);
                    if (raw != null) {
                        field("h", sha256Prefix12(raw));
                    }
                }
                end();
            }
        }

        private void commentDiag(String text) {
            if (text == null) {
                return;
            }
            String t = text.toLowerCase(Locale.ROOT);
            int code = 0;
            if (t.contains("jumptable") || t.contains("jump table")) {
                code = DIAG_UNRESOLVED_JUMP_TABLE;
            }
            else if (t.contains("does not return") || t.contains("non-returning")) {
                code = DIAG_NON_RETURNING_CALL;
            }
            else if (t.contains("bad instruction") || t.contains("unreachable")
                || t.contains("overlapping instruction")) {
                code = DIAG_OBFUSCATED_CONTROL_FLOW;
            }
            else if (t.contains("spacebase") || t.contains("stack")) {
                code = DIAG_STACK_FRAME_INCOMPLETE;
            }
            else if (t.contains("type propagation") || t.contains("could not reconcile")) {
                code = DIAG_TYPE_INFERENCE_FALLBACK;
            }
            else if (t.contains("indirect")) {
                code = DIAG_UNRESOLVED_INDIRECT_CALL;
            }
            else if (t.contains("tail call")) {
                code = DIAG_TAIL_CALL_DETECTED;
            }
            else if (t.contains("unaligned")) {
                code = DIAG_UNALIGNED_ACCESS;
            }
            if (code != 0 && diagsSent.add(code) && begin("diag")) {
                field("c", code);
                end();
            }
        }

        private boolean unaryHint(ClangOpToken tok) {
            PcodeOp op = tok.getPcodeOp();
            String t = tok.getText() == null ? "" : tok.getText().trim();
            if (op == null) {
                return false;
            }
            int oc = op.getOpcode();
            return switch (t) {
                case "*" -> oc != PcodeOp.INT_MULT && oc != PcodeOp.FLOAT_MULT;
                case "&" -> oc != PcodeOp.INT_AND && oc != PcodeOp.BOOL_AND;
                case "-" -> oc == PcodeOp.INT_2COMP || oc == PcodeOp.FLOAT_NEG;
                default -> false;
            };
        }

        // --- JSON object building ----------------------------------------

        private boolean begin(String kind) {
            if (count >= MAX_TOKENS) {
                truncated = true;
                return false;
            }
            if (count++ > 0) {
                out.append(',');
            }
            out.append("{\"k\":\"").append(kind).append('"');
            return true;
        }

        private void end() {
            out.append('}');
        }

        private void field(String name, String value) {
            out.append(",\"").append(name).append("\":");
            quote(out, value == null ? "" : value);
        }

        private void field(String name, long value) {
            out.append(",\"").append(name).append("\":").append(value);
        }

        private void addr(String name, Address a) {
            out.append(",\"").append(name).append("\":").append(hex(a.getOffset()));
        }
    }

    // ------------------------------------------------------------------
    // Program helpers
    // ------------------------------------------------------------------

    private static boolean isStringLiteral(String t) {
        return t.startsWith("\"") || t.startsWith("L\"") || t.startsWith("u\"")
            || t.startsWith("U\"") || t.startsWith("u8\"");
    }

    /** A default-space address for a constant, if it lies in program memory. */
    private Address ram(long offset) {
        try {
            Address a = currentProgram.getAddressFactory().getDefaultAddressSpace()
                .getAddress(offset);
            return currentProgram.getMemory().contains(a) ? a : null;
        }
        catch (RuntimeException e) {
            return null;
        }
    }

    /** Raw bytes of the string at {@code a}, without its terminator. */
    private byte[] stringBytes(Address a) {
        try {
            Data d = getDataAt(a);
            if (d != null && d.hasStringValue() && d.getLength() > 0
                && d.getLength() <= MAX_STRING_BYTES) {
                byte[] raw = d.getBytes();
                return stripTerminator(raw, charSize(d.getDataType()));
            }
            Memory mem = currentProgram.getMemory();
            List<Byte> buf = new ArrayList<>();
            for (int i = 0; i < MAX_STRING_BYTES; i++) {
                byte b = mem.getByte(a.add(i));
                if (b == 0) {
                    break;
                }
                buf.add(b);
            }
            byte[] raw = new byte[buf.size()];
            for (int i = 0; i < raw.length; i++) {
                raw[i] = buf.get(i);
            }
            return raw;
        }
        catch (Exception e) {
            return null;
        }
    }

    private static int charSize(DataType dt) {
        String n = dt == null ? "" : dt.getName().toLowerCase(Locale.ROOT);
        if (n.contains("unicode32") || n.contains("wchar32")) {
            return 4;
        }
        if (n.contains("unicode") || n.contains("wchar16")) {
            return 2;
        }
        return 1;
    }

    private static byte[] stripTerminator(byte[] raw, int unit) {
        if (raw.length < unit) {
            return raw;
        }
        for (int i = raw.length - unit; i < raw.length; i++) {
            if (raw[i] != 0) {
                return raw;
            }
        }
        byte[] out = new byte[raw.length - unit];
        System.arraycopy(raw, 0, out, 0, out.length);
        return out;
    }

    private static String sha256Prefix12(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(12);
            for (int i = 0; i < 6; i++) {
                sb.append(String.format("%02x", d[i] & 0xff));
            }
            return sb.toString();
        }
        catch (Exception e) {
            return "";
        }
    }

    // ------------------------------------------------------------------
    // Minimal strict JSON reader for the request side (RFC 8259 subset:
    // objects, arrays, strings, integers, decimals, booleans, null)
    // ------------------------------------------------------------------

    private static final class MiniJson {
        private static final int MAX_DEPTH = 32;
        private final String s;
        private int i;

        MiniJson(String s) {
            this.s = s;
        }

        Object parseDocument() {
            ws();
            Object v = value(0);
            ws();
            if (i != s.length()) {
                throw fail();
            }
            return v;
        }

        private static IllegalArgumentException fail() {
            return new IllegalArgumentException("json");
        }

        private void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    i++;
                }
                else {
                    break;
                }
            }
        }

        private char peek() {
            if (i >= s.length()) {
                throw fail();
            }
            return s.charAt(i);
        }

        private Object value(int depth) {
            if (depth > MAX_DEPTH) {
                throw fail();
            }
            char c = peek();
            switch (c) {
                case '{':
                    return object(depth + 1);
                case '[':
                    return array(depth + 1);
                case '"':
                    return string();
                case 't':
                    literal("true");
                    return Boolean.TRUE;
                case 'f':
                    literal("false");
                    return Boolean.FALSE;
                case 'n':
                    literal("null");
                    return null;
                default:
                    return number();
            }
        }

        private void literal(String lit) {
            if (!s.startsWith(lit, i)) {
                throw fail();
            }
            i += lit.length();
        }

        private Map<String, Object> object(int depth) {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;
            ws();
            if (peek() == '}') {
                i++;
                return m;
            }
            while (true) {
                ws();
                if (peek() != '"') {
                    throw fail();
                }
                String key = string();
                ws();
                if (peek() != ':') {
                    throw fail();
                }
                i++;
                ws();
                if (m.containsKey(key)) {
                    throw fail();
                }
                m.put(key, value(depth));
                ws();
                char c = peek();
                i++;
                if (c == '}') {
                    return m;
                }
                if (c != ',') {
                    throw fail();
                }
            }
        }

        private List<Object> array(int depth) {
            List<Object> l = new ArrayList<>();
            i++;
            ws();
            if (peek() == ']') {
                i++;
                return l;
            }
            while (true) {
                ws();
                l.add(value(depth));
                ws();
                char c = peek();
                i++;
                if (c == ']') {
                    return l;
                }
                if (c != ',') {
                    throw fail();
                }
            }
        }

        private String string() {
            StringBuilder sb = new StringBuilder();
            i++;
            while (true) {
                char c = peek();
                i++;
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw fail();
                }
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                char e = peek();
                i++;
                switch (e) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) {
                            throw fail();
                        }
                        try {
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        }
                        catch (NumberFormatException ex) {
                            throw fail();
                        }
                        i += 4;
                    }
                    default -> throw fail();
                }
            }
        }

        private static final Pattern INTEGER = Pattern.compile("-?(0|[1-9][0-9]*)");
        private static final Pattern DECIMAL =
            Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][-+]?[0-9]+)?");

        private Object number() {
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
            String lit = s.substring(start, i);
            if (INTEGER.matcher(lit).matches()) {
                try {
                    return Long.parseLong(lit);
                }
                catch (NumberFormatException e) {
                    return Double.parseDouble(lit);
                }
            }
            if (DECIMAL.matcher(lit).matches()) {
                return Double.parseDouble(lit);
            }
            throw fail();
        }
    }
}
