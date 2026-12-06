// lyse T3 pre-analysis: turn off analyzers that cost minutes and add nothing
// to background decompilation.
//
// Clean-room (lyse ARCHITECTURE.md section 8.3, component 6). Written only from
// the public Ghidra GhidraScript JavaDoc (getCurrentAnalysisOptionsAndValues,
// setAnalysisOption). See ../PROVENANCE.md.
//
// Run as `analyzeHeadless ... -preScript LysePreAnalysis.java`. A pre-script
// runs after import and before auto-analysis, so option changes apply to the
// analysis pass. The script reads no target data and prints only analyzer
// names that ship with Ghidra.
//
// @category Lyse

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import ghidra.app.script.GhidraScript;

public class LysePreAnalysis extends GhidraScript {

    /** Analyzers disabled by exact name (docs/SOTA-STACK.md, Ghidra row). */
    private static final String[] DISABLE_EXACT = {
        "Decompiler Parameter ID",
        "Aggressive Instruction Finder",
        "GCC Exception Handlers",
        "Windows x86 PE Exception Handling",
        "Exception Handling",
        "EH Frame",
    };

    /**
     * Any other analyzer toggle whose name names C++ exception-handling
     * tables. Matched case-insensitively.
     */
    private static final String[] DISABLE_CONTAINING = {
        "exception handl",
        "eh frame",
        "exception table",
    };

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            return;
        }
        Map<String, String> current = getCurrentAnalysisOptionsAndValues(currentProgram);
        List<String> disabled = new ArrayList<>();
        for (Map.Entry<String, String> e : current.entrySet()) {
            String name = e.getKey();
            String value = e.getValue();
            // Analyzer on/off toggles are top-level boolean options;
            // "Analyzer.Sub Option" entries are left alone.
            if (name == null || name.indexOf('.') >= 0) {
                continue;
            }
            if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value)) {
                continue;
            }
            if (shouldDisable(name)) {
                setAnalysisOption(currentProgram, name, "false");
                disabled.add(name);
            }
        }
        println("LysePreAnalysis: disabled " + disabled.size() + " analyzers " + disabled);
    }

    private static boolean shouldDisable(String name) {
        for (String exact : DISABLE_EXACT) {
            if (exact.equals(name)) {
                return true;
            }
        }
        String lower = name.toLowerCase(Locale.ROOT);
        for (String part : DISABLE_CONTAINING) {
            if (lower.contains(part)) {
                return true;
            }
        }
        return false;
    }
}
