// Investiga o bloco do encoder: decompila funcoes do codec/VES e segue o cfg
// de gravacao ate onde o bitrate vira parametro do encoder; procura limites
// (VBV/MaxBitRate/buffer).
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

public class ExtractEncoder extends GhidraScript {
    DecompInterface decomp;

    public void run() throws Exception {
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        Set<Function> funcs = new LinkedHashSet<>();

        // funcoes-alvo diretas
        long[] directFuncs = { 0xfc0e74f2L };
        // strings do codec/VES/bitrate cujas funcoes queremos
        long[] strAnchors = {
            0xfc0412fcL, // VideoBitrate : %08lxH
            0xfc25d148L, // + ConBitRate : %08x
            0xfc25d1f0L, // + VesAveBitRate : %08x
            0xfc1e9b00L, // DlphCodecSetBase:%d:%d
            0xfc1e6d24L, // video_path__SetCodecLayerFrame input_format:%x
            0xfc1f53b4L  // Type8A VideoBitrate
        };

        println("############## ANCORAS DE STRING -> FUNCAO ##############");
        for (long s : strAnchors) {
            Address sa = toAddr(s);
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            int n=0;
            while (it.hasNext()) {
                Function f = getFunctionContaining(it.next().getFromAddress());
                if (f!=null) { println("  \""+cstr(sa)+"\" -> "+f.getName()+" @"+f.getEntryPoint()); funcs.add(f); n++; }
            }
            if (n==0) println("  \""+cstr(sa)+"\" (sem func xref)");
        }
        for (long fa : directFuncs) {
            Function f = getFunctionAt(toAddr(fa));
            if (f==null) f = getFunctionContaining(toAddr(fa));
            if (f!=null) funcs.add(f);
        }

        // busca de vocabulario de limite
        println("\n############## BUSCA: VBV / MaxBitRate / buffer ##############");
        String[] needles = {"MaxBitRate","MaxBitrate","VBV","Vbv","vbv","VesMax","PeakBitRate",
                             "BufferFull","VbvBuf","vbv_buf","max_bitrate","VesBufferSize","RateControl",
                             "ratecontrol","CBR","VBR","VesMaxBitRate"};
        for (String nd : needles) {
            Address a = find(null, nd.getBytes());
            while (a != null) {
                println("  \""+nd+"\" @ "+a+" : \""+cstr(a)+"\"");
                a = find(a.add(1), nd.getBytes());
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
