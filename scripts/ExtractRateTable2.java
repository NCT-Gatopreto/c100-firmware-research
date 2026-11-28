// Resolve as tabelas de descritor de modo (DAT_fc26cd60..70) e dumpa as
// framerates (+0xc) de cada descritor; tambem hexdump da regiao de taxas 0x33d400.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class ExtractRateTable2 extends GhidraScript {
    public void run() throws Exception {
        long base = 0xFC000000L;
        long[] dats = {0xfc26cd60L,0xfc26cd64L,0xfc26cd68L,0xfc26cd6cL,0xfc26cd70L};
        long[] offs = {0,0x54,0xa8,0xfc,0x150};
        println("#### Bases das tabelas de descritor ####");
        for (long d: dats){
            int v = currentProgram.getMemory().getInt(toAddr(d));
            long lv = v & 0xffffffffL;
            boolean flash = lv>=base && lv<base+currentProgram.getMemory().getSize();
            println(String.format("  [0x%08x] = 0x%08x %s", d, lv, flash?"(flash)":"(RAM?)"));
            if (flash) {
                for (long o: offs){
                    try {
                        Address de = toAddr(lv + o);
                        int fr = currentProgram.getMemory().getShort(de.add(0xc)) & 0xffff;
                        int w  = currentProgram.getMemory().getShort(de.add(0x4)) & 0xffff;
                        int h  = currentProgram.getMemory().getShort(de.add(0x6)) & 0xffff;
                        println(String.format("      desc +0x%03x: w=%d h=%d framerate(+0xc)=%d", o, w, h, fr));
                    } catch (Exception e) { println("      desc +0x"+Long.toHexString(o)+" erro"); }
                }
            }
        }
        println("\n#### Hexdump regiao de taxas 0x33d400..0x33d520 ####");
        long start = 0x33d400;
        for (long o=start; o<start+0x120; o+=16){
            StringBuilder hex=new StringBuilder(); StringBuilder u16=new StringBuilder();
            for (int i=0;i<16;i++){ int b=currentProgram.getMemory().getByte(toAddr(base+o+i))&0xff; hex.append(String.format("%02x ",b)); }
            for (int i=0;i<16;i+=2){ int v=currentProgram.getMemory().getShort(toAddr(base+o+i))&0xffff; u16.append(v+" "); }
            println(String.format("  0x%06x: %s | u16: %s", o, hex.toString(), u16.toString()));
        }
        println("\n#### FIM ####");
    }
}
