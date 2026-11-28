#!/usr/bin/env python3
"""Probe de formato/cripto de um firmware Canon (.FIM). Uso: probe_fw.py <fim>"""
import sys, math
from collections import Counter

def ent(b):
    if not b: return 0.0
    c=Counter(b); n=len(b); e=0.0
    for v in c.values():
        p=v/n; e-=p*math.log2(p)
    return e

def zero_rate_xor(data, period, samples=2_000_000):
    # taxa de bytes zero em (data[i] xor data[i+period])
    n=min(len(data)-period, samples); z=0
    for i in range(0,n):
        if data[i]^data[i+period]==0: z+=1
    return z/n if n else 0.0

def main():
    p=sys.argv[1]
    with open(p,"rb") as f: data=f.read()
    print(f"Arquivo: {p}\nTamanho: {len(data)} bytes ({len(data)/1e6:.1f} MB)")
    print("\n== Header (primeiros 48 bytes) ==")
    head=data[:48]
    print("hex :", head.hex())
    print("ascii:", "".join(chr(c) if 32<=c<127 else "." for c in head))
    print("\n== Entropia ==")
    print(f"  primeiro 1MB : {ent(data[:1_000_000]):.3f} bits/byte")
    print(f"  meio (1MB)   : {ent(data[len(data)//2:len(data)//2+1_000_000]):.3f}")
    print(f"  ultimos 64KB : {ent(data[-65536:]):.3f}")
    print("\n== Teste de periodo XOR (taxa de bytes zero em data[i]^data[i+P]) ==")
    for P in [16,256,1024,4096,0x1040,0x2080]:
        print(f"  P=0x{P:x} ({P:>5}): {zero_rate_xor(data,P)*100:.2f}%")
    # byte mais comum global (pista de cripto por byte unico / nenhuma)
    c=Counter(data[:2_000_000]).most_common(1)[0]
    print(f"\nByte mais comum no inicio: 0x{c[0]:02x} ({c[1]/2_000_000*100:.2f}%)")

if __name__=="__main__":
    main()
