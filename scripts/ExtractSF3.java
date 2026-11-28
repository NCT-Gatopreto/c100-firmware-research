// Acha o entry real do validador S&F procurando referencias de chamada (bl)
// para enderecos na regiao 0xfc0f2000..0xfc0f22e0, cria a funcao e decompila.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.ArrayList;
import java.util.List;

public class ExtractSF3 extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        List<Long> entries = new ArrayList<>();
        println("#### procurando alvos de chamada em 0xfc0f2000..0xfc0f22e0 ####");
        for (long a = 0xfc0f2000L; a <= 0xfc0f22e0L; a += 2) {
            Address aa = toAddr(a);
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(aa);
            while (it.hasNext()) {
                Reference r = it.next();
                if (r.getReferenceType().isCall()) {
                    println(String.format("  call -> 0x%08x  de %s", a, r.getFromAddress()));
                    if (!entries.contains(a)) entries.add(a);
                }
            }
        }
        if (entries.isEmpty()) {
            println("  nenhum alvo de chamada; usando 0xfc0f2000 como fallback");
            entries.add(0xfc0f2000L);
        }
        for (long e : entries) {
            Address ea = toAddr(e);
            Function f = getFunctionContaining(ea);
            if (f == null) { disassemble(ea); f = createFunction(ea, null); }
            if (f == null) { println("nao criou funcao em "+ea); continue; }
            println("\n==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
            DecompileResults res = decomp.decompileFunction(f, 160, new ConsoleTaskMonitor());
            if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
            else println("  (falha: "+(res!=null?res.getErrorMessage():"null")+")");
        }
        println("\n#### FIM ####");
    }
}
