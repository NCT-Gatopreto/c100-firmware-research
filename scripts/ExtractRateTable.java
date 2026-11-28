// Decompila FUN_fc26cc48 (lookup de descritor de modo; +0xc = framerate) e
// dumpa a tabela de modos/taxas para ver todas as framerates (e se 120 existe).
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExtractRateTable extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        Function f = getFunctionContaining(toAddr(0xfc26cc48L));
        if (f == null) { disassemble(toAddr(0xfc26cc48L)); f = createFunction(toAddr(0xfc26cc48L), null); }
        if (f != null) {
            println("==================== " + f.getName() + " @ " + f.getEntryPoint() + " ====================");
            DecompileResults res = decomp.decompileFunction(f, 120, new ConsoleTaskMonitor());
            if (res!=null && res.decompileCompleted()) println(res.getDecompiledFunction().getC());
            else println("  (falha)");
        } else println("sem func em fc26cc48");

        // Tenta localizar a tabela: varre a regiao de dados perto do fim da func
        // e procura entradas cujo +0xc (ushort) seja uma framerate conhecida.
        // Framerate codes observados: 2397(0x95d),2997(0xbb5),5000,5994(0x176a).
        // Procuramos tambem 120-ish: 12000, 0x2ee0(12000), 11988(0x2ed4), 120000.
        println("\n#### Varredura por framerates conhecidas em tabelas de dados (0x..., ushort) ####");
        int[] codes = {2397,2997,5000,5994,2500,2398,6000,12000,11988,0x1770,0x2ed4,0x2ee0};
        // procura sequencias onde aparecem 2397 e 2997 e 5994 proximas (= tabela de rates)
        long base = 0xFC000000L;
        long size = currentProgram.getMemory().getSize();
        // limita a busca a faixas de dados plausiveis (apos o codigo): 0x30000..0x400000
        for (long off = 0x30000; off < 0x400000; off += 2) {
            try {
                int v = currentProgram.getMemory().getShort(toAddr(base+off)) & 0xffff;
                if (v==2397 || v==0x176a) {
                    // checa vizinhanca por outras rates
                    boolean near=false;
                    for (int d=-0x40; d<=0x40; d+=2) {
                        int w = currentProgram.getMemory().getShort(toAddr(base+off+d)) & 0xffff;
                        if (w==2997 || w==5994 || w==2997) { near=true; break; }
                    }
                    if (near) println(String.format("  rate %d @ file 0x%06x (rt 0x%08x)", v, off, base+off));
                }
            } catch (Exception e) {}
        }
        println("\n#### FIM ####");
    }
}
