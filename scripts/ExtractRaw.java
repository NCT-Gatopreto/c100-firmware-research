// Decompila as funcoes do caminho de RAW: dump de dimensoes do sensor (~0x5508f8),
// save de raw (~0x082f52), e Raw Add->H V (~0x078a5e). Revela resolucao e mecanismo.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractRaw extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] sites={0xfc5508f8L,0xfc082f52L,0xfc078a5eL,0xfc0786a2L};
        Set<Function> funcs=new LinkedHashSet<>();
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionContaining(a);
            if(f==null){
                Address entry=null;
                for(long p=s-0x500;p<s;p+=2){
                    int hw=currentProgram.getMemory().getShort(toAddr(p))&0xffff;
                    if((hw&0xFF00)==0xB500 || hw==0xE92D) entry=toAddr(p);
                }
                if(entry==null) entry=toAddr(s-0xa0);
                disassemble(entry); f=createFunction(entry,null);
            }
            if(f!=null) funcs.add(f); else println("sem func p/ "+a);
        }
        for(Function f:funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,160,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
}
