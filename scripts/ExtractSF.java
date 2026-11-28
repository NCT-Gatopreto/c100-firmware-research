// Decompila a funcao de setup/validacao do Slow&Fast (~0xfc0f22d8) e resolve
// o limite de framerate conformado (DAT_fc16bdbc) e DATs vizinhos.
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

public class ExtractSF extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        println("#### VALORES DE DATs (limites/ponteiros) ####");
        long[] dats = {0xfc16bdbcL,0xfc16bd88L,0xfc16bd8cL};
        for (long d: dats){
            try { int v=currentProgram.getMemory().getInt(toAddr(d));
                println(String.format("  [0x%08x] = 0x%08x (%d)", d, v, v & 0xffffffffL)); }
            catch(Exception e){ println("  [0x"+Long.toHexString(d)+"] erro "+e); }
        }

        Set<Function> funcs = new LinkedHashSet<>();
        // funcao S&F (contendo o ADR em 0xf22d8) + callers de mp4_getFrameTime
        long[] entries = {0xfc0f22d8L};
        for (long a: entries){ Function f=getFunctionContaining(toAddr(a)); if(f!=null) funcs.add(f); else println("sem func em "+toAddr(a)); }
        // callers de FUN_fc16ba00 (mp4_getFrameTime)
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(toAddr(0xfc16ba00L));
        while(it.hasNext()){ Reference r=it.next(); if(r.getReferenceType().isCall()){ Function f=getFunctionContaining(r.getFromAddress()); if(f!=null) funcs.add(f);} }

        println("\n#### DECOMPILACAO ####");
        for (Function f: funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try { DecompileResults res=decomp.decompileFunction(f,120,new ConsoleTaskMonitor());
                if(res!=null&&res.decompileCompleted()) println(res.getDecompiledFunction().getC());
                else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
