// Acha e decompila a verificacao de header do .FIM (quem referencia o magic
// VKIX em 0xfc002010 / 0xfc020020) e a leitura de versao do update.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractHdrCheck extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] magicAddrs={0xfc002010L,0xfc020020L};
        Set<Function> funcs=new LinkedHashSet<>();
        for(long m:magicAddrs){
            Address ma=toAddr(m);
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(ma);
            int n=0;
            while(it.hasNext()){
                Reference r=it.next();
                Function f=getFunctionContaining(r.getFromAddress());
                println("ref->0x"+Long.toHexString(m)+" de "+r.getFromAddress()+(f!=null?" ("+f.getName()+")":""));
                if(f!=null) funcs.add(f); n++;
            }
            if(n==0) println("(sem ref a 0x"+Long.toHexString(m)+")");
        }
        int n=0;
        for(Function f:funcs){
            if(n++>4){ println("(...)"); break; }
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,160,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
