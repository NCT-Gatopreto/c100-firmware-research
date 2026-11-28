// Explora a cadeia do bitrate: chamadores do seletor FUN_fc16afcc, as funcoes
// que imprimem VideoBitrate / RecorderMP4RecBitRate(Sub), e procura
// clamp/validacao ou checagem contra velocidade de cartao.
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

public class ExtractBitrateMod extends GhidraScript {
    DecompInterface decomp;

    public void run() throws Exception {
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        Set<Function> funcs = new LinkedHashSet<>();

        // 1. chamadores do seletor de bitrate
        long selector = 0xfc16afccL;
        println("############## CHAMADORES DE FUN_fc16afcc (seletor de bitrate) ##############");
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(toAddr(selector));
        while (it.hasNext()) {
            Reference r = it.next();
            if (r.getReferenceType().isCall() || r.getReferenceType().isData()) {
                Function f = getFunctionContaining(r.getFromAddress());
                println("  " + r.getFromAddress() + " " + r.getReferenceType()
                        + (f!=null?"  func="+f.getName()+" @"+f.getEntryPoint():""));
                if (f!=null) funcs.add(f);
            }
        }

        // 2. funcoes das strings de bitrate
        long[] strs = {0xfc0412fcL, 0xfc0fa8a8L, 0xfc0fa9a4L, 0xfc0f42c4L, 0xfc0f52ccL};
        println("\n############## FUNCOES QUE USAM AS STRINGS DE BITRATE ##############");
        for (long s : strs) {
            Address sa = toAddr(s);
            ReferenceIterator i2 = currentProgram.getReferenceManager().getReferencesTo(sa);
            while (i2.hasNext()) {
                Function f = getFunctionContaining(i2.next().getFromAddress());
                if (f!=null) { println("  \""+cstr(sa)+"\" usada por "+f.getName()+" @"+f.getEntryPoint()); funcs.add(f); }
            }
        }

        println("\n############## DECOMPILACAO ##############");
        for (Function f : funcs) {
            println("\n==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 90, new ConsoleTaskMonitor());
                if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
                else println("  (falha)");
            } catch (Exception e) { println("  erro: "+e); }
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
