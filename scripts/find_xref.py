#!/usr/bin/env python3
"""Acha xrefs (pool literal + ADR Thumb) para enderecos de runtime dados.
Uso: find_xref.py <firmware> <rt_hex> [rt_hex...]"""
import sys
BASE=0xFC000000
WIN=0x4000
def load(p):
    with open(p,"rb") as f: return f.read()
def adr_target(data, off):
    if off+1>=len(data): return None
    hw1=data[off]|(data[off+1]<<8); pc=(BASE+off+4)&~3
    if (hw1&0xF800)==0xA000: return pc+(hw1&0xFF)*4
    if off+3<len(data) and ((hw1&0xFBFF)==0xF20F or (hw1&0xFBFF)==0xF2AF):
        hw2=data[off+2]|(data[off+3]<<8); i=(hw1>>10)&1
        imm12=(i<<11)|(((hw2>>12)&7)<<8)|(hw2&0xFF)
        return pc+imm12 if (hw1&0xFBFF)==0xF20F else pc-imm12
    return None
def main():
    data=load(sys.argv[1])
    for h in sys.argv[2:]:
        rt=int(h,16); off=rt-BASE
        print(f"\n=== alvo rt 0x{rt:08x} (file 0x{off:06x}) ===")
        ptr=rt.to_bytes(4,"little"); n=0; s=0
        while True:
            p=data.find(ptr,s)
            if p==-1: break
            print(f"  pool@0x{p:06x} (rt 0x{BASE+p:08x})"); n+=1; s=p+1
        if n==0: print("  (sem ponteiro de pool)")
        m=0
        for o in range(max(0,off-WIN), min(len(data),off+WIN)):
            r=adr_target(data,o)
            if r==rt:
                print(f"  ADR @0x{o:06x} (rt 0x{BASE+o:08x})"); m+=1
        if m==0: print("  (sem ADR em +-16KB)")
if __name__=="__main__": main()
