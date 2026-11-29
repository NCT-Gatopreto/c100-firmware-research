// Decompila as checagens pre-flight do update: FUN_fc0d806a e FUN_fc0d7f78
// (chamadas por FUN_fc1721ba antes de flashear). Uma delas verifica header/checksum.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExtractPreflight extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] sites={0xfc0d806aL,0xfc0d7f78L};
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionAt(a);
            if(f==null) f=getFunctionContaining(a);
            if(f==null){ disassemble(a); f=createFunction(a,null); }
            if(f!=null){
                println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
                try{ DecompileResults r=decomp.decompileFunction(f,160,new ConsoleTaskMonitor());
                    if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
                catch(Exception e){ println("  erro: "+e); }
            } else println("sem func p/ "+a);
        }
        println("\n#### FIM ####");
    }
}
