#!/usr/bin/env python3
"""
Procura instrucoes Thumb ADR (endereco PC-relativo) que apontem para as
strings de interesse, dentro de uma janela ao redor delas. Essas strings
nao tem ponteiro absoluto -> sao referenciadas por ADR/ADDW/SUBW.

base = 0xFC000000.

Encodings Thumb:
- ADR T1 (16b): (hw & 0xF800)==0xA000 ; ADD Rd,PC,#imm8*4 ;
    target = Align(addr+4,4) + imm8*4
- ADDW T4 (32b): hw1 & 0xFBFF == 0xF20F (Rn=PC=1111) ; imm12=i:imm3:imm8 ;
    target = Align(addr+4,4) + imm12
- SUBW T4 (32b): hw1 & 0xFBFF == 0xF2AF ; target = Align(addr+4,4) - imm12

Tambem decodifica o Rd para sabermos em qual registrador o ponteiro da
string vai parar (ajuda a ler a rotina de dump).
Uso: adr_scan.py <firmware>
"""
import sys
BASE = 0xFC000000
WINDOW = 0x4000  # 16 KB antes da string

def load(path):
    with open(path,"rb") as f: return f.read()

def adr_target(data, off):
    """Retorna (target_runtime, rd, mnem) se ha ADR/ADDW/SUBW em off."""
    if off+1 >= len(data): return None
    hw1 = data[off] | (data[off+1]<<8)
    pc = (BASE + off + 4) & ~3
    # T1 16b
    if (hw1 & 0xF800) == 0xA000:
        rd = (hw1 >> 8) & 0x7
        imm8 = hw1 & 0xFF
        return (pc + imm8*4, rd, "adr.n")
    # 32b ADDW/SUBW com Rn=PC
    if off+3 < len(data):
        if (hw1 & 0xFBFF) == 0xF20F or (hw1 & 0xFBFF) == 0xF2AF:
            hw2 = data[off+2] | (data[off+3]<<8)
            i = (hw1 >> 10) & 1
            imm3 = (hw2 >> 12) & 7
            rd = (hw2 >> 8) & 0xF
            imm8 = hw2 & 0xFF
            imm12 = (i<<11)|(imm3<<8)|imm8
            if (hw1 & 0xFBFF) == 0xF20F:
                return (pc + imm12, rd, "addw")
            else:
                return (pc - imm12, rd, "subw")
    return None

def scan_for_string(data, s):
    idx = data.find(s)
    name = s.decode(errors="replace")
    print(f"=== '{name}'  @0x{idx:06x} (rt 0x{BASE+idx:08x}) ===")
    if idx == -1:
        print("  nao encontrada\n"); return
    target_rt = BASE + idx
    lo = max(0, idx - WINDOW)
    found = []
    for off in range(lo, idx):  # ADR so aponta pra frente a partir de PC; a string esta depois do codigo
        r = adr_target(data, off)
        if r and r[0] == target_rt:
            found.append((off, r[1], r[2]))
    # tambem checa janela depois (SUBW pode apontar pra tras)
    for off in range(idx, min(len(data), idx+WINDOW)):
        r = adr_target(data, off)
        if r and r[0] == target_rt:
            found.append((off, r[1], r[2]))
    if found:
        for off, rd, mnem in found:
            print(f"  XREF {mnem} @0x{off:06x} (rt 0x{BASE+off:08x})  -> r{rd} = &string")
    else:
        print("  nenhum ADR/ADDW/SUBW aponta pra essa string em +-16KB")
    print()
    return found

def main():
    data = load(sys.argv[1])
    print(f"Firmware {len(data)} bytes base=0x{BASE:08x}\n")
    strings = [
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].number",
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].bitrate",
        b"RecorderMovieMedia[RECORDER_RECSLOT_SUB].bitrate",
        b"RecorderMovieMedia[RECORDER_RECSLOT_SUB].number",
        b"GetHdmiOutputFormat=0x%x",
        b"HdmiConnectStatus=0x%x",
    ]
    for s in strings:
        scan_for_string(data, s)

if __name__ == "__main__":
    main()
