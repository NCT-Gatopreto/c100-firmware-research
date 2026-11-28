// Mapeia a tabela de modos de gravacao e o caminho de cor/HDMI.
// Para cada string-alvo: lista xrefs; se o xref for dado (entrada de tabela),
// dumpa bytes ao redor; se for codigo, decompila a funcao (dedup).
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

public class ExtractFormats extends GhidraScript {
    DecompInterface decomp;

    public void run() throws Exception {
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        // modos de gravacao (nomes); esperamos uma tabela de structs apontando aqui
        long[] modeStrs = {0xfc1cd9ccL,0xfc1cd9e0L,0xfc1cda04L,0xfc1cda14L,
                           0xfc1cda24L,0xfc1cda34L,0xfc1cda44L};
        // caminho de cor/saida
        long[] colorStrs = {0xfc70d94fL,0xfc70d958L,0xfc70d95fL};
        long[] codeStrs  = {0xfc1e7a40L,0xfc16b348L,0xfc0fa8a8L,0xfc0fa9a4L,0xfc0412fcL};

        Set<Function> funcs = new LinkedHashSet<>();

        println("############## TABELA DE MODOS DE GRAVACAO ##############");
        for (long s : modeStrs) {
            Address sa = toAddr(s);
            println("\n-- \"" + cstr(sa) + "\" @ " + sa + " --");
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            int n=0;
            while (it.hasNext()) {
                Reference r = it.next();
                Address from = r.getFromAddress();
                Function f = getFunctionContaining(from);
                println("  xref " + from + "  " + r.getReferenceType()
                        + (f!=null?"  func="+f.getName():"  (dado)"));
                if (f==null) {
                    // provavel entrada de tabela: dump 0x1c bytes ao redor
                    dumpWords(from.subtract(8), 10);
                } else funcs.add(f);
                n++;
            }
            if (n==0) println("  (sem xref)");
        }

        println("\n############## CAMINHO DE COR (YCbCr422/RGB444/YCbCr444) ##############");
        for (long s : colorStrs) {
            Address sa = toAddr(s);
            println("\n-- \"" + cstr(sa) + "\" @ " + sa + " --");
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            while (it.hasNext()) {
                Reference r = it.next();
                Function f = getFunctionContaining(r.getFromAddress());
                println("  xref " + r.getFromAddress() + (f!=null?"  func="+f.getName():"  (dado)"));
                if (f!=null) funcs.add(f);
            }
        }

        for (long s : codeStrs) {
            Address sa = toAddr(s);
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(sa);
            while (it.hasNext()) {
                Function f = getFunctionContaining(it.next().getFromAddress());
                if (f!=null) funcs.add(f);
            }
        }

        println("\n############## DECOMPILACAO (funcoes de formato/codec/HDMI) ##############");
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

    void dumpWords(Address a, int nwords) {
        try {
            for (int i=0;i<nwords;i++){
                Address wa = a.add(i*4L);
                int v = currentProgram.getMemory().getInt(wa);
                String extra="";
                long lv = v & 0xffffffffL;
                if (lv>=0xfc000000L && lv < 0xfc000000L+currentProgram.getMemory().getSize()) {
                    extra = " -> \"" + cstr(toAddr(lv)) + "\"";
                }
                println(String.format("      %s: 0x%08x (%d)%s", wa, v, v, extra));
            }
        } catch (Exception e) { println("      (dump erro "+e+")"); }
    }

    String cstr(Address a){
        try{ byte[] b=new byte[48]; currentProgram.getMemory().getBytes(a,b);
            StringBuilder s=new StringBuilder();
            for(byte x:b){ if(x>=0x20&&x<0x7e)s.append((char)x); else break;}
            return s.toString();
        }catch(Exception e){return "?";}
    }
}
