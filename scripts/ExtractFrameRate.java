// Rastreia framerate: Slow&Fast (S&F), limite 120p, e a fonte de VesFrameRate.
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

public class ExtractFrameRate extends GhidraScript {
    DecompInterface decomp;
    public void run() throws Exception {
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        Set<Function> funcs = new LinkedHashSet<>();
        long[] strs = {
            0xfc0f23c8L, // before S&F_FR=%d FR=%d SR=%d
            0xfc0f2830L, // ERROR S&F illegal setting
            0xfc16bdc0L, // mp4_getFrameTime: Pb 120p Over NG
            0xfc0fa8c4L, // RecorderMP4RecFrameRate = %d
            0xfc16c484L, // MovieDescEx FrameRate ERR Rate Scale
            0xfc143498L  // GetFrameRateSystemFrequency
        };
        println("############## FUNCOES DE FRAMERATE / S&F ##############");
        for (long s : strs) {
            Address sa = toAddr(s);
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            int n=0;
            while (it.hasNext()) {
                Function f = getFunctionContaining(it.next().getFromAddress());
                if (f!=null){ println("  \""+cstr(sa)+"\" -> "+f.getName()+" @"+f.getEntryPoint()); funcs.add(f); n++; }
            }
            if(n==0) println("  \""+cstr(sa)+"\" (sem func xref)");
        }
        println("\n############## DECOMPILACAO ##############");
        for (Function f : funcs) {
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 90, new ConsoleTaskMonitor());
                if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
                else println("  (falha)");
            } catch (Exception e){ println("  erro: "+e); }
        }
        println("\n############## FIM ##############");
    }
    String cstr(Address a){
        try{ byte[] b=new byte[64]; currentProgram.getMemory().getBytes(a,b);
            StringBuilder s=new StringBuilder();
            for(byte x:b){ if(x>=0x20&&x<0x7e)s.append((char)x); else break;}
            return s.toString();
        }catch(Exception e){return "?";}
    }
}
