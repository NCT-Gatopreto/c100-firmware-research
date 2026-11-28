// C100: decompila o registro de comandos recdp (~0x09392c) e o handler de
// "recdp codec" / "recdp media" para ver se da pra selecionar MPEG-2/422.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractRecdp extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        Set<Function> funcs=new LinkedHashSet<>();
        // funcao de registro (contem o ADR 0x09392c)
        long[] sites={0xfc09392cL};
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionContaining(a);
            if(f==null){
                Address entry=null;
                for(long p=s-0x600;p<s;p+=2){
                    int hw=currentProgram.getMemory().getShort(toAddr(p))&0xffff;
                    if((hw&0xFF00)==0xB500 || hw==0xE92D) entry=toAddr(p);
                }
                if(entry!=null){ disassemble(entry); f=createFunction(entry,null); }
            }
            if(f!=null) funcs.add(f);
        }
        for(Function f:funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,120,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
