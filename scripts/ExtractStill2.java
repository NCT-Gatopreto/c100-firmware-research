// Decompila o caminho de foto do usuario (strings "[ui] Still Capture Request"
// em 0xb2797/0xb284a) com busca de prologo mais ampla; procura resolucao/fonte.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractStill2 extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] sites={0xfc0b2797L,0xfc0b284aL};
        Set<Function> funcs=new LinkedHashSet<>();
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionContaining(a);
            if(f==null){
                Address entry=null;
                for(long p=s-0xc00;p<s;p+=2){
                    int hw=currentProgram.getMemory().getShort(toAddr(p))&0xffff;
                    // push {..,lr}: B5xx ; push.w {..,lr}: E92D ; stmdb sp!: E92D
                    if((hw&0xFF00)==0xB500 || hw==0xE92D) { entry=toAddr(p); }
                }
                if(entry!=null){ disassemble(entry); f=createFunction(entry,null); }
            }
            if(f!=null) funcs.add(f); else println("sem func p/ "+a+" (entry nao achado)");
        }
        for(Function f:funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,180,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
