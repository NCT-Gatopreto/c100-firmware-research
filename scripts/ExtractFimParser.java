// Decompila o parser do .FIM (~0x172492, strings SYS UPDATE_M3/VIC/R4/FIM)
// para mapear o header, a tabela de componentes e os campos de checksum.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractFimParser extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] sites={0xfc172492L,0xfc038e66L};
        Set<Function> funcs=new LinkedHashSet<>();
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionContaining(a);
            if(f==null){
                Address entry=null;
                for(long p=s-0x800;p<s;p+=2){
                    int hw=currentProgram.getMemory().getShort(toAddr(p))&0xffff;
                    if((hw&0xFF00)==0xB500 || hw==0xE92D) entry=toAddr(p);
                }
                if(entry!=null){ disassemble(entry); f=createFunction(entry,null); }
            }
            if(f!=null) funcs.add(f); else println("sem func p/ "+a);
        }
        for(Function f:funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,200,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
