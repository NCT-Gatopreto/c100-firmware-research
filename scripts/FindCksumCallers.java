// Acha chamadores do verificador/calculador de checksum e decompila,
// para localizar o ponteiro de dados, o tamanho e o offset do checksum guardado.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class FindCksumCallers extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] targets={0xfc14a96cL,0xfc14a950L};
        Set<Function> callers=new LinkedHashSet<>();
        for(long t:targets){
            Address ta=toAddr(t);
            Function tf=getFunctionContaining(ta);
            println("### chamadores de "+(tf!=null?tf.getName():("@"+ta))+" ###");
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(ta);
            while(it.hasNext()){
                Reference r=it.next();
                if(r.getReferenceType().isCall()){
                    Function f=getFunctionContaining(r.getFromAddress());
                    println("  "+r.getFromAddress()+(f!=null?"  "+f.getName()+" @"+f.getEntryPoint():""));
                    if(f!=null) callers.add(f);
                }
            }
        }
        int n=0;
        for(Function f:callers){
            if(n++>3){ println("(...)"); break; }
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,160,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
