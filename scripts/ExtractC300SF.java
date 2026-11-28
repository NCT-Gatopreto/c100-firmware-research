// C300 II (VLB4): decompila a tabela de formatos (via string de 4K) e a logica
// de S&F (saf_framerate / S&F_Num / SlowFastRec), para comparar com a C100 II.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractC300SF extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] strs={
            0xfc0c3528L, // "3840x2160 29.97p YCC422/8bit All-I"
            0xfc0c33ecL, // "1920x1080 59.94p YCC422/8bit LongGOP"
            0xfc230fb4L, // saf_framerate: %d
            0xfc26aaf0L, // reso:%s chroma:%s depth:%s S&F_Num=%d
            0xfc298a24L, // SlowFastRec
            0xfc3213a4L  // Init StopGopInt S&F_Num
        };
        Set<Function> funcs=new LinkedHashSet<>();
        println("#### C300 II: xrefs das strings de formato/S&F ####");
        for(long s:strs){
            Address sa=toAddr(s);
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(sa);
            int n=0;
            while(it.hasNext()){
                Function f=getFunctionContaining(it.next().getFromAddress());
                if(f!=null){ println("  "+cstr(sa,40)+" -> "+f.getName()+" @"+f.getEntryPoint()); funcs.add(f); n++; }
            }
            if(n==0) println("  "+cstr(sa,40)+" (sem func xref)");
        }
        println("\n#### DECOMPILACAO ####");
        int count=0;
        for(Function f:funcs){
            if(count++>6) { println("\n(...mais funcoes omitidas...)"); break; }
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,90,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
    String cstr(Address a,int max){
        try{ byte[] b=new byte[max]; currentProgram.getMemory().getBytes(a,b);
            StringBuilder s=new StringBuilder(); for(byte x:b){ if(x>=0x20&&x<0x7e)s.append((char)x); else break;}
            return "\""+s+"\"";
        }catch(Exception e){return "?";}
    }
}
