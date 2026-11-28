// Forca desmontagem/criacao da funcao de setup do S&F (regiao ~0xfc0f22xx) e
// decompila, para ver as taxas de captura (FR/SR) permitidas e se 120 e aceito.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExtractSF2 extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        long adrSite = 0xfc0f22d8L; // dentro da funcao S&F
        // acha o prologo (push {...,lr}) ate 0x600 bytes antes, alinhado em 2
        Address entry = null;
        for (long a = adrSite - 0x600; a < adrSite; a += 2) {
            try {
                int hw = currentProgram.getMemory().getShort(toAddr(a)) & 0xffff;
                // push {reglist, lr}: 0xB5xx ; push.w {...,lr}: E92D (bytes 2d e9 -> short 0xe92d)
                if ((hw & 0xFF00) == 0xB500) entry = toAddr(a);
                if (hw == 0xE92D) entry = toAddr(a);
            } catch (Exception e) {}
        }
        println("Prologo S&F candidato: " + entry);
        if (entry == null) entry = toAddr(0xfc0f2200L);

        Function f = getFunctionContaining(toAddr(adrSite));
        if (f == null) {
            disassemble(entry);
            f = createFunction(entry, null);
            if (f == null) { // tenta uma janela maior
                disassemble(toAddr(0xfc0f2100L));
                f = createFunction(entry, null);
            }
        }
        if (f == null) { println("Nao consegui criar funcao; dump bruto desmontado:");
            // fallback: decompila por endereco bruto nao da; so avisa
            return; }
        println("\n==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
        DecompileResults res = decomp.decompileFunction(f, 120, new ConsoleTaskMonitor());
        if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
        else println("  (falha decompile: "+(res!=null?res.getErrorMessage():"null")+")");
        println("\n#### FIM ####");
    }
}
