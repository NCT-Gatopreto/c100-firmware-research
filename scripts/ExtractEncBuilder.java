// Acha quem PREENCHE o CWR_TRIC_ENC_INIT_PARAM_T: chamadores do dumper
// FUN_fc25c932 e do consumidor de cfg FUN_fc0e74f2, e decompila.
// Campos-chave (byte off): VesBuffSize +0x0c, ConBitRate +0x60, VesHsize +0x68,
// VesVsize +0x6c, VesAveBitRate +0x78, VesMaxBitRate +0x7c, VesProfile +0x90.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class ExtractEncBuilder extends GhidraScript {
    DecompInterface decomp;

    public void run() throws Exception {
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        Set<Function> funcs = new LinkedHashSet<>();

        long[] targets = { 0xfc25c932L, 0xfc0e74f2L };
        for (long t : targets) {
            Address ta = toAddr(t);
            Function tf = getFunctionContaining(ta);
            println("############## CHAMADORES DE " + (tf!=null?tf.getName():("@"+ta)) + " ##############");
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(ta);
            while (it.hasNext()) {
                Reference r = it.next();
                if (!r.getReferenceType().isCall()) continue;
                Function f = getFunctionContaining(r.getFromAddress());
                println("  " + r.getFromAddress() + (f!=null?"  func="+f.getName()+" @"+f.getEntryPoint():""));
                if (f!=null) funcs.add(f);
            }
        }

        println("\n############## DECOMPILACAO ##############");
        for (Function f : funcs) {
            println("\n==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 120, new ConsoleTaskMonitor());
                if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
                else println("  (falha)");
            } catch (Exception e) { println("  erro: "+e); }
        }
        println("\n############## FIM ##############");
    }
}
