#!/usr/bin/env python3
"""Patch de bitrate no firmware DESCRIPTOGRAFADO da C100 Mark II.
Altera a constante de bitrate de um modo (0x0400_<kbps>) na tabela 0x16b32c..0x16b344.
Reversivel (so troca os 16 bits baixos). NAO reencripta nem grava na camera.
Uso: patch_bitrate.py <dec_in> <dec_out> <file_off_hex> <novo_kbps>
"""
import sys, struct

def main():
    din, dout = sys.argv[1], sys.argv[2]
    off = int(sys.argv[3], 16)
    new_kbps = int(sys.argv[4])
    if not (0 < new_kbps <= 0xFFFF):
        print("ERRO: kbps deve caber em u16 (<=65535). Teto estrutural do campo.")
        return
    data = bytearray(open(din, "rb").read())
    orig = struct.unpack_from("<I", data, off)[0]
    hi = orig & 0xFFFF0000
    old_kbps = orig & 0xFFFF
    if hi != 0x04000000:
        print(f"AVISO: 16 bits altos em 0x{off:x} nao sao 0x0400 (={orig:08x}). Abortando por seguranca.")
        return
    new_val = hi | new_kbps
    struct.pack_into("<I", data, off, new_val)
    open(dout, "wb").write(data)
    print(f"Offset 0x{off:06x}:")
    print(f"  antes : 0x{orig:08x}  ({old_kbps} kbps = {old_kbps/1000:.1f} Mbps)")
    print(f"  depois: 0x{new_val:08x}  ({new_kbps} kbps = {new_kbps/1000:.1f} Mbps)")
    # diff de verificacao
    a = open(din,"rb").read(); b = bytes(data)
    diffs = [i for i in range(len(a)) if a[i]!=b[i]]
    print(f"  bytes alterados: {len(diffs)} em {[hex(x) for x in diffs]}")
    print(f"Saida: {dout}")

if __name__ == "__main__":
    main()
