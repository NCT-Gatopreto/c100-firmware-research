// XF205: acha o dumper do VES (ref da string "+ ConBitRate") e seu chamador
// (o builder), decompila para ler ConFormat/VesProfile/VinIPFormat do modo 422.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractXFEnc extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        Set<Function> dumpers=new LinkedHashSet<>();
        // string "+ ConBitRate" @ 0xfc241b20 ; "+ VesProfile" @ 0xfc241c70
        for(long s: new long[]{0xfc241b20L,0xfc241c70L,0xfc241ab0L}){
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(toAddr(s));
            while(it.hasNext()){ Function f=getFunctionContaining(it.next().getFromAddress()); if(f!=null) dumpers.add(f); }
        }
        Set<Function> builders=new LinkedHashSet<>();
        println("#### dumpers do VES ####");
        for(Function d: dumpers){
            println("  dumper "+d.getName()+" @"+d.getEntryPoint());
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(d.getEntryPoint());
            while(it.hasNext()){ Reference r=it.next(); if(r.getReferenceType().isCall()){ Function c=getFunctionContaining(r.getFromAddress()); if(c!=null) builders.add(c); } }
        }
        println("\n#### DECOMPILACAO dos builders ####");
        int n=0;
        for(Function f: builders){
            if(n++>3){ println("(...)"); break; }
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,160,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
