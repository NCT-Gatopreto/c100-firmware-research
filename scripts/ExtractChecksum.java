// Decompila o algoritmo de checksum (func_0xfc14a950) e procura a verificacao
// de nivel de .FIM (parse do header/magic). Tambem lista strings de magic.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExtractChecksum extends GhidraScript {
    public void run() throws Exception {
        DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
        long[] sites={0xfc14a950L};
        for(long s:sites){
            Address a=toAddr(s);
            Function f=getFunctionContaining(a);
            if(f==null){ disassemble(a); f=createFunction(a,null); }
            if(f!=null){
                println("==================== "+f.getName()+" @ "+f.getEntryPoint()+" ====================");
                DecompileResults r=decomp.decompileFunction(f,120,new ConsoleTaskMonitor());
                if(r!=null&&r.decompileCompleted()) println(r.getDecompiledFunction().getC()); else println("  (falha)");
            } else println("sem func p/ "+a);
        }
        // procura referencias ao magic do .FIM (bytes 'VKIX' = 0x58494b56 LE)
        println("\n#### busca pelo magic VKIX (0x58494b56) como imediato/dado ####");
        byte[] magic={0x56,0x4b,0x49,0x58};
        Address at=currentProgram.getMinAddress();
        int found=0;
        while(at!=null && found<12){
            Address hit=find(at, magic);
            if(hit==null) break;
            println("  'VKIX' @ "+hit);
            at=hit.add(1); found++;
        }
        println("\n#### FIM ####");
    }
}
