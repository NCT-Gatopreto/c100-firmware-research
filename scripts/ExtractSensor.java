// Investiga o driver do sensor (Omar_SensorVdProc / SensorVdProc) e a relacao
// framerate->timing; procura qualquer modo de scan 120 e decompila as funcoes.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet; import java.util.Set;

public class ExtractSensor extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        Set<Function> funcs=new LinkedHashSet<>();
        long[] s2={0xfc552078L,0xfc551ca4L,0xfc143498L,0xfc1e97c4L,0xfc1e9e40L,0xfc1e9e64L};
        println("#### funcoes do driver de sensor / framerate ####");
        for(long s:s2){ Address sa=toAddr(s);
            ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(sa);
            int n=0;
            while(it.hasNext()){ Function f=getFunctionContaining(it.next().getFromAddress());
                if(f!=null){ println("  \""+cstr(sa)+"\" -> "+f.getName()+" @"+f.getEntryPoint()); funcs.add(f); n++; } }
            if(n==0) println("  \""+cstr(sa)+"\" (sem func xref)");
        }
        println("\n#### DECOMPILACAO ####");
        for(Function f:funcs){
            println("\n==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
            try{ DecompileResults r=decomp.decompileFunction(f,90,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)"); }
            catch(Exception e){ println("  erro: "+e); }
        }
        println("\n#### FIM ####");
    }
    String cstr(Address a){ try{ byte[] b=new byte[56]; currentProgram.getMemory().getBytes(a,b);
        StringBuilder s=new StringBuilder(); for(byte x:b){ if(x>=0x20&&x<0x7e)s.append((char)x); else break;} return s.toString(); }catch(Exception e){return "?";} }
}
