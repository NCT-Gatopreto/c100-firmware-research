#!/usr/bin/env python3
"""
Enumera todas as referencias (pool literal) ao global da struct
RecorderMovieMedia (0x008f3464) e a globais vizinhos, para achar as
funcoes que LEEM/ESCREVEM o bitrate de cada slot.
base=0xFC000000.
Uso: find_global_refs.py <firmware> [hexvalue]
"""
import sys
import capstone
BASE=0xFC000000

def load(p):
    with open(p,"rb") as f: return f.read()

def find_all(data, needle):
    locs=[]; s=0
    while True:
        i=data.find(needle,s)
        if i==-1: break
        locs.append(i); s=i+1
    return locs

def func_start_before(data, off, maxback=0x600):
    """Acha um provavel prologo de funcao (push {..,lr}) antes de off."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    lo=max(0, off-maxback)
    best=None
    # varre alinhado em 2 bytes procurando push {...,lr} (0xb5xx) ou push.w
    for a in range(lo, off, 2):
        hw=data[a]|(data[a+1]<<8)
        if (hw & 0xFE00)==0xB400 and (hw & 0x0100):  # push {reglist, lr}
            best=a
        # push.w {...,lr}: e92d ....
        if data[a]==0x2d and data[a+1]==0xe9:
            best=a
    return best

def main():
    data=load(sys.argv[1])
    val = int(sys.argv[2],16) if len(sys.argv)>2 else 0x008f3464
    needle = val.to_bytes(4,"little")
    print(f"Global 0x{val:08x} (LE {needle.hex()})")
    locs=find_all(data, needle)
    print(f"Ocorrencias no binario: {len(locs)}\n")
    for pl in locs:
        fs = func_start_before(data, pl)
        tag = f"func~0x{fs:06x} (rt 0x{BASE+fs:08x})" if fs is not None else "func? (sem prologo em 0x600 antes)"
        print(f"  pool@0x{pl:06x} (rt 0x{BASE+pl:08x})  {tag}")

if __name__=="__main__":
    main()
