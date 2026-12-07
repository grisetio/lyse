// Clean headless benchmark script for Ghidra 12.2 (single-core comparison against zword & kuna).
// Supports modes:
//   sweep <out_json>                  - decompile all non-external functions in program
//   targets <targets_json> <out_json> - decompile listed entry VAs (in raw file VA space)
// Prints READY_MS <ms> <func_count> <image_base> to stdout once openProgram() completes.
//
// @category Bench

import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class BenchDecompile extends GhidraScript {

    private static String escapeJson(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    @Override
    protected void run() throws Exception {
        long tReadyWall = System.currentTimeMillis();
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: BenchDecompile.java <sweep|targets> ...");
            return;
        }
        String mode = args[0];

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        opts.grabFromProgram(currentProgram);
        ifc.setOptions(opts);
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(true);
        ifc.setSimplificationStyle("decompile");
        if (!ifc.openProgram(currentProgram)) {
            printerr("BenchDecompile: openProgram failed");
            return;
        }

        long imageBase = currentProgram.getImageBase().getOffset();
        int totalFuncs = currentProgram.getFunctionManager().getFunctionCount();
        long tOpenDoneWall = System.currentTimeMillis();
        println("BENCH_READY " + tOpenDoneWall + " " + totalFuncs + " 0x" + Long.toHexString(imageBase)
            + " open_ms=" + (tOpenDoneWall - tReadyWall));

        StringBuilder json = new StringBuilder(65536);
        json.append("{\n");
        json.append("  \"image_base\": \"0x").append(Long.toHexString(imageBase)).append("\",\n");
        json.append("  \"total_functions\": ").append(totalFuncs).append(",\n");
        json.append("  \"open_program_ms\": ").append(tOpenDoneWall - tReadyWall).append(",\n");
        json.append("  \"results\": [\n");

        try {
            if ("sweep".equals(mode)) {
                String outPath = args[1];
                int timeoutS = args.length >= 3 ? Integer.parseInt(args[2]) : 30;
                FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
                boolean first = true;
                while (it.hasNext()) {
                    Function f = it.next();
                    if (f.isExternal()) continue;
                    long t0 = System.nanoTime();
                    DecompileResults res = ifc.decompileFunction(f, timeoutS, monitor);
                    double ms = (System.nanoTime() - t0) / 1e6;
                    boolean ok = res != null && res.decompileCompleted() && res.getDecompiledFunction() != null;
                    String c = ok ? res.getDecompiledFunction().getC() : null;
                    String err = ok ? null : (res != null ? res.getErrorMessage() : "null result");
                    if (!first) json.append(",\n");
                    first = false;
                    json.append("    {\"va\": \"0x").append(Long.toHexString(f.getEntryPoint().getOffset()))
                        .append("\", \"name\": ").append(escapeJson(f.getName()))
                        .append(", \"ok\": ").append(ok)
                        .append(", \"ms\": ").append(String.format("%.3f", ms))
                        .append(", \"error\": ").append(escapeJson(err))
                        .append(", \"code\": ").append(escapeJson(c))
                        .append("}");
                }
                json.append("\n  ]\n}\n");
                Files.write(Paths.get(outPath), json.toString().getBytes(StandardCharsets.UTF_8));
            } else if ("targets".equals(mode)) {
                String targetsArg = args[1]; // comma-separated hex VAs or @file
                String outPath = args[2];
                int timeoutS = args.length >= 4 ? Integer.parseInt(args[3]) : 30;
                boolean addImageBase = args.length >= 5 && "rebase".equals(args[4]);
                String raw = targetsArg.startsWith("@")
                    ? new String(Files.readAllBytes(Paths.get(targetsArg.substring(1))), StandardCharsets.UTF_8)
                    : targetsArg;
                List<String> addrs = new ArrayList<>();
                Matcher m = Pattern.compile("0[xX][0-9a-fA-F]+").matcher(raw);
                while (m.find()) {
                    addrs.add(m.group());
                }
                boolean first = true;
                for (String hexAddr : addrs) {
                    long rawVa = Long.parseUnsignedLong(hexAddr.substring(2), 16);
                    long va = rawVa;
                    Address addr = toAddr(va);
                    Function f = getFunctionAt(addr);
                    if (f == null && addImageBase && imageBase != 0 && rawVa < imageBase) {
                        va = rawVa + imageBase;
                        addr = toAddr(va);
                        f = getFunctionAt(addr);
                    }
                    if (f == null) {
                        // Try creating function at address (disassemble if needed)
                        try {
                            if (getInstructionAt(addr) == null) {
                                disassemble(addr);
                            }
                            f = createFunction(addr, null);
                        } catch (Exception e) {
                            f = null;
                        }
                    }
                    if (f == null && imageBase != 0 && rawVa < imageBase && !addImageBase) {
                        // Fallback: check rebased VA (PIE ELF default base 0x100000)
                        va = rawVa + imageBase;
                        addr = toAddr(va);
                        f = getFunctionAt(addr);
                        if (f == null) {
                            try {
                                if (getInstructionAt(addr) == null) {
                                    disassemble(addr);
                                }
                                f = createFunction(addr, null);
                            } catch (Exception e) {
                                f = null;
                            }
                        }
                    }
                    long t0 = System.nanoTime();
                    boolean ok = false;
                    String c = null;
                    String err = null;
                    String name = null;
                    if (f == null || f.isExternal()) {
                        err = "function_not_found";
                    } else {
                        name = f.getName();
                        DecompileResults res = ifc.decompileFunction(f, timeoutS, monitor);
                        ok = res != null && res.decompileCompleted() && res.getDecompiledFunction() != null;
                        c = ok ? res.getDecompiledFunction().getC() : null;
                        err = ok ? null : (res != null ? res.getErrorMessage() : "null result");
                    }
                    double ms = (System.nanoTime() - t0) / 1e6;
                    if (!first) json.append(",\n");
                    first = false;
                    json.append("    {\"requested_va\": ").append(escapeJson(hexAddr))
                        .append(", \"resolved_va\": \"0x").append(Long.toHexString(va)).append("\"")
                        .append(", \"name\": ").append(escapeJson(name))
                        .append(", \"ok\": ").append(ok)
                        .append(", \"ms\": ").append(String.format("%.3f", ms))
                        .append(", \"error\": ").append(escapeJson(err))
                        .append(", \"code\": ").append(escapeJson(c))
                        .append("}");
                }
                json.append("\n  ]\n}\n");
                Files.write(Paths.get(outPath), json.toString().getBytes(StandardCharsets.UTF_8));
            }
        } finally {
            ifc.dispose();
        }
    }
}
