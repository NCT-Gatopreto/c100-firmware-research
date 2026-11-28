// Script Ghidra (headless postScript) para a pesquisa do firmware da C100 Mark II.
// Depois da auto-analise: lista refs ao global da struct RecorderMovieMedia
// (0x008f3464), acha xrefs das strings-alvo e decompila as funcoes que tocam
// a struct, para identificar o escritor do campo bitrate (+0x10 MAIN, +0x24 SUB)
// e a origem do valor.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class ExtractBitrate extends GhidraScript {
    private DecompInterface decomp;

    public void run() throws Exception {
        long[] globals = { 0x008f3464L };
        long[] knownFuncs = { 0xfc0bc4d0L, 0xfc0bdc3eL, 0xfc0be3d8L };
        long[] strAddrs = { 0xfc0be4fcL, 0xfc0be5ecL, 0xfc0be628L, 0xfc0be718L,
                            0xfc0b1314L, 0xfc0b134cL };

        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        Set<Function> toDecompile = new LinkedHashSet<>();

        println("############## REFS AO GLOBAL 0x008f3464 ##############");
        for (long g : globals) {
            Address ga = toAddr(g);
            println("Global " + ga);
            try {
                ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(ga);
                int n = 0;
                while (it.hasNext()) {
                    Reference r = it.next();
                    Address from = r.getFromAddress();
                    Function f = getFunctionContaining(from);
                    println("  from " + from + "  type=" + r.getReferenceType()
                            + "  func=" + (f != null ? f.getName() + " @" + f.getEntryPoint() : "?"));
                    if (f != null) toDecompile.add(f);
                    n++;
                }
                if (n == 0) println("  (nenhuma ref registrada - endereco fora de bloco de memoria)");
            } catch (Exception e) {
                println("  erro: " + e);
            }
        }

        println("\n############## XREFS DAS STRINGS-ALVO ##############");
        for (long s : strAddrs) {
            Address sa = toAddr(s);
            println("String " + sa + " : \"" + getStringAt(sa) + "\"");
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            int n = 0;
            while (it.hasNext()) {
                Reference r = it.next();
                Function f = getFunctionContaining(r.getFromAddress());
                println("  from " + r.getFromAddress()
                        + "  func=" + (f != null ? f.getName() + " @" + f.getEntryPoint() : "?"));
                if (f != null) toDecompile.add(f);
                n++;
            }
            if (n == 0) println("  (sem refs - provavel ADR nao resolvido como ref)");
        }

        for (long fa : knownFuncs) {
            Address a = toAddr(fa);
            Function f = getFunctionContaining(a);
            if (f == null) f = getFunctionAt(a);
            if (f != null) toDecompile.add(f);
            else println("Sem funcao em " + a + " (analise nao criou?)");
        }

        println("\n############## DECOMPILACAO ##############");
        for (Function f : toDecompile) {
            println("\n==================== " + f.getName() + " @ " + f.getEntryPoint()
                    + " ====================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 120, new ConsoleTaskMonitor());
                if (res != null && res.decompileCompleted()) {
                    println(res.getDecompiledFunction().getC());
                } else {
                    println("  (falha: " + (res != null ? res.getErrorMessage() : "null") + ")");
                }
            } catch (Exception e) {
                println("  erro decompile: " + e);
            }
        }
        println("\n############## FIM ##############");
    }

    String getStringAt(Address a) {
        try {
            Data d = getDataAt(a);
            if (d != null && d.hasStringValue()) return d.getValue().toString();
        } catch (Exception e) { }
        try {
            byte[] b = new byte[80];
            currentProgram.getMemory().getBytes(a, b);
            StringBuilder sb = new StringBuilder();
            for (byte x : b) {
                if (x >= 0x20 && x < 0x7e) sb.append((char) x); else break;
            }
            return sb.toString();
        } catch (Exception e) { return "?"; }
    }
}
