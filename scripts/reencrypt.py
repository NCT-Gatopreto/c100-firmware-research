#!/usr/bin/env python3
"""Reencripta o firmware descriptografado (patched) de volta a .FIM, com o
XOR de 0x1040. Verifica round-trip (header VKIX) e o diff vs original."""
import sys
dec_patched = sys.argv[1]   # VKI7_decrypted_bitrate50.bin
dec_orig    = sys.argv[2]   # VKI7_decrypted.bin (sem patch)
keyf        = sys.argv[3]
out         = sys.argv[4]   # VKI7_bitrate50.FIM

key = open(keyf, "rb").read(); P = len(key)
dp = open(dec_patched, "rb").read()
do = open(dec_orig, "rb").read()

def enc(data):
    return bytes(data[i] ^ key[i % P] for i in range(len(data)))

fim_patched = enc(dp)   # .FIM modificado
fim_orig    = enc(do)   # deveria reproduzir o .FIM original
open(out, "wb").write(fim_patched)

head = fim_orig[:16]
print("Header reconstruido (reencript do original):")
print("  hex  :", head.hex())
print("  ascii:", "".join(chr(c) if 32 <= c < 127 else "." for c in head))
diffs = [i for i in range(len(fim_patched)) if fim_patched[i] != fim_orig[i]]
print(f"\nBytes diferentes (patched vs original reconstruido): {len(diffs)}")
for i in diffs:
    print(f"  0x{i:06x}: orig {fim_orig[i]:02x} -> patched {fim_patched[i]:02x}")
print(f"\n.FIM salvo: {out}  ({len(fim_patched)} bytes)")
