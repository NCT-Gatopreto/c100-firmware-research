#!/usr/bin/env python3
"""
Investiga COMO as strings RECORDER_RECSLOT_* sao referenciadas, ja que
nenhum ponteiro de 32 bits aponta para o inicio delas.

base = 0xFC000000 (confirmada: 22125 ponteiros de pool caem em string-start).

Faz:
1. Constroi o conjunto de TODOS os offsets que sao alvo de algum ponteiro
   absoluto (palavra LE 4-alinhada no range [base, base+fsize)).
2. Para cada string-alvo, acha o ponteiro-alvo mais proximo em
   [O-512, O+len] -> revela referencia a header de struct antes da string.
3. Dump hex/ASCII da regiao ao redor das strings para entender a estrutura
   (tabela? ponteiros interleaved? nomes consecutivos?).
Uso: probe_refs.py <firmware>
"""
import sys
import numpy as np
import bisect

BASE = 0xFC000000

def load(path):
    with open(path, "rb") as f:
        return f.read()

def pointer_target_offsets(data):
    b = np.frombuffer(data, dtype=np.uint8)
    m = (len(b)//4)*4
    w = b[:m].reshape(-1,4).astype(np.uint32)
    words = w[:,0] | (w[:,1]<<8) | (w[:,2]<<16) | (w[:,3]<<24)
    off = words.astype(np.int64) - np.int64(BASE)
    valid = (off >= 0) & (off < len(data))
    offs = np.unique(off[valid]).tolist()
    # tambem mantem mapa offset_alvo -> lista de locais de pool (4-aligned)
    pool_index = {}
    idxs = np.nonzero(valid)[0]
    for i in idxs.tolist():
        tgt = int(words[i]) - BASE
        pool_index.setdefault(tgt, []).append(i*4)
    return offs, pool_index

def hexdump(data, start, length):
    end = min(len(data), start+length)
    out = []
    for o in range(start, end, 16):
        chunk = data[o:o+16]
        hexs = " ".join(f"{c:02x}" for c in chunk)
        asc = "".join(chr(c) if 0x20<=c<=0x7e else "." for c in chunk)
        out.append(f"  0x{o:06x}: {hexs:<48} {asc}")
    return "\n".join(out)

def main():
    data = load(sys.argv[1])
    print(f"Firmware {len(data)} bytes, base=0x{BASE:08x}\n")
    offs, pool_index = pointer_target_offsets(data)
    print(f"Offsets distintos alvo de ponteiro absoluto: {len(offs)}\n")

    targets = [
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].number",
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].bitrate",
        b"RecorderMovieMedia[RECORDER_RECSLOT_SUB].bitrate",
        b"GetHdmiOutputFormat=0x%x",
        b"HdmiConnectStatus=0x%x",
    ]
    for t in targets:
        idx = data.find(t)
        name = t.decode(errors="replace")
        print(f"=== '{name}'  @0x{idx:06x} (rt 0x{BASE+idx:08x}) ===")
        if idx == -1:
            print("  nao encontrada\n"); continue
        # ponteiros-alvo proximos
        lo = bisect.bisect_left(offs, idx-512)
        hi = bisect.bisect_right(offs, idx+len(t))
        near = offs[lo:hi]
        if near:
            print("  ponteiros-alvo proximos (offset  delta_vs_string  #pools):")
            for o in near:
                print(f"    0x{o:06x}  delta={o-idx:+5d}  pools={len(pool_index.get(o,[]))} ex={['0x%06x'%p for p in pool_index.get(o,[])[:3]]}")
        else:
            print("  nenhum ponteiro-alvo em [O-512, O+len]")
        print()

    # Dump da regiao das strings RECORDER para ver a estrutura
    anchor = data.find(b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].number")
    print(f"=== Dump regiao RECORDER (ancora 0x{anchor:06x}) ===")
    print(hexdump(data, anchor-64, 64+0x260))

if __name__ == "__main__":
    main()
