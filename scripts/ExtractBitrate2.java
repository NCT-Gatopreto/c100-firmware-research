// Segunda passada: decompila a rotina de dump, o computador de valor
// (FUN_fc14ac06) e o getter de flags (FUN_fc0d4456), e resolve os valores
// dos globais da struct. Saida limpa para arquivo.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExtractBitrate2 extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        println("#### VALORES DOS GLOBAIS (ponteiros em pool) ####");
        long[] dats = { 0xfc0bc590L, 0xfc0bc598L, 0xfc0bc694L, 0xfc0bcb8cL,
                        0xfc0bcbbcL, 0xfc0bcbdcL, 0xfc0bdd98L };
        for (long d : dats) {
            try {
                int v = currentProgram.getMemory().getInt(toAddr(d));
                println(String.format("  [0x%08x] = 0x%08x (%d)", d, v, v & 0xffffffffL));
            } catch (Exception e) { println(String.format("  [0x%08x] erro %s", d, e)); }
        }

        long[] funcs = {
            0xfc0be3c4L,  // rotina de dump RecorderMovieMedia
            0xfc14ac06L,  // computa valor por midia
            0xfc0d4456L,  // getter de flags de capacidade
            0xfc0bbef0L,  // h2v compare
            0xfc14acfaL   // usado no ramo slot==2 (hidden area)
        };
        println("\n#### DECOMPILACAO ####");
        for (long fa : funcs) {
            Address a = toAddr(fa);
            Function f = getFunctionContaining(a);
            if (f == null) {
                println("\n==== sem funcao em " + a + "; tentando disassemble/create ====");
                disassemble(a);
                f = createFunction(a, null);
            }
            if (f == null) { println("  (nao foi possivel obter funcao em " + a + ")"); continue; }
            println("\n==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 120, new ConsoleTaskMonitor());
                if (res != null && res.decompileCompleted())
                    println(res.getDecompiledFunction().getC());
                else
                    println("  (falha: " + (res != null ? res.getErrorMessage() : "null") + ")");
            } catch (Exception e) { println("  erro: " + e); }
        }
        println("\n#### FIM ####");
    }
}
