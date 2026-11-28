#!/usr/bin/env python3
"""
Desmonta a funcao de dump de RecorderMovieMedia (ao redor de 0xbe3d8) e a
regiao HDMI (0xb11c8), anotando:
- ADR -> qual string
- LDR literal -> endereco alvo e, se for ponteiro, o valor absoluto
  armazenado no pool (provavelmente o ponteiro-base da struct)
- offsets de LDR/STR [rN, #imm] (offsets dos membros da struct)
base = 0xFC000000.
Uso: disasm_func.py <firmware> <start_off_hex> <len_hex>
"""
import sys
import capstone
BASE = 0xFC000000

def load(p):
    with open(p,"rb") as f: return f.read()

def get_cstr(data, off, maxlen=80):
    out=[]; i=off
    while i<len(data) and 0x20<=data[i]<=0x7e and len(out)<maxlen:
        out.append(chr(data[i])); i+=1
    return "".join(out)

def word_at(data, off):
    if off+4>len(data): return None
    return int.from_bytes(data[off:off+4],"little")

def main():
    data = load(sys.argv[1])
    start = int(sys.argv[2],16)
    length = int(sys.argv[3],16)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = False
    code = data[start:start+length]
    print(f"=== Desmontagem 0x{start:06x}..0x{start+length:06x} (rt 0x{BASE+start:08x}) ===")
    for insn in md.disasm(code, start):
        addr = insn.address
        rt = BASE + addr
        line = f"  0x{addr:06x} (rt 0x{rt:08x}): {insn.mnemonic:8} {insn.op_str}"
        ann = ""
        m = insn.mnemonic
        ops = insn.op_str
        # ADR -> string
        if m.startswith("adr"):
            # formato: "rX, #0xNNNN" (capstone ja resolve o alvo absoluto em addr-space do insn)
            # recalcula: alvo = Align(addr+4,4)+imm  -- capstone mostra o alvo como imediato absoluto
            try:
                tgt = int(ops.split("#")[-1],16)
                foff = tgt  # capstone usa o mesmo espaco de enderecos do disasm (start-based)
                s = get_cstr(data, foff)
                if s: ann = f"   ; -> \"{s}\""
            except Exception: pass
        # LDR literal: "rX, [pc, #0xNN]" -> capstone resolve como "[pc, #imm]"; calcula pool
        if m.startswith("ldr") and "pc" in ops:
            try:
                imm = int(ops.split("#")[-1].rstrip("]"),16)
                pool = ((addr+4)&~3)+imm
                val = word_at(data, pool)
                ann = f"   ; pool@0x{pool:06x} = 0x{val:08x}"
                if val is not None and BASE <= val < BASE+len(data):
                    foff = val-BASE
                    s = get_cstr(data, foff)
                    if s: ann += f" -> \"{s}\""
                    else: ann += f" -> data@0x{foff:06x}"
            except Exception: pass
        print(line+ann)

if __name__=="__main__":
    main()
