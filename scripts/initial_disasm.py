#!/usr/bin/env python3
"""
Analise inicial do firmware descriptografado da C100 Mark II usando Capstone
(alternativa ao Ghidra para rodar headless nesta sessao).

Etapas:
1. Desmonta os primeiros bytes como ARM (modo ARM, 32-bit) para confirmar a
   tabela de vetores de interrupcao.
2. Desmonta a partir do ponto onde o codigo troca para Thumb (ADR/ORR/BX).
3. Lista strings interessantes relacionadas a video/codec/HDMI/cartao SD,
   com seus offsets no arquivo.
"""
import sys
import re
import capstone

DEC = "firmware/VKI7_decrypted.bin"

def load():
    with open(DEC, "rb") as f:
        return f.read()

def disasm_arm_vectors(data, count=8):
    print("=== Tabela de vetores (modo ARM, primeiros 8 words) ===")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    offset = 0
    for i in range(count):
        chunk = data[offset:offset+4]
        for insn in md.disasm(chunk, offset):
            print(f"  0x{insn.address:04x}: {insn.bytes.hex():10} {insn.mnemonic} {insn.op_str}")
        offset += 4

def find_thumb_switch(data, search_range=0x200):
    """Procura o padrao ADR r0,X / ORR r0,r0,#1 / BX r0 (bytes: xx xx 8f e2 / 01 00 80 e3 / 10 ff 2f e1)"""
    pattern = bytes.fromhex("10ff2fe1")  # BX r0
    idx = data.find(pattern, 0, search_range)
    print(f"\n=== Busca pelo padrao de troca para Thumb (BX r0) ===")
    if idx == -1:
        print("  Nao encontrado nos primeiros", hex(search_range), "bytes")
        return None
    print(f"  BX r0 encontrado em 0x{idx:04x}")
    # Desmonta os 16 bytes anteriores em ARM para contexto
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    start = max(0, idx - 16)
    print("  Contexto (modo ARM):")
    for insn in md.disasm(data[start:idx+4], start):
        print(f"    0x{insn.address:04x}: {insn.mnemonic} {insn.op_str}")
    return idx

def disasm_thumb_after(data, start_offset, length=0x80):
    print(f"\n=== Codigo Thumb/Thumb-2 a partir de 0x{start_offset:04x} ===")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    chunk = data[start_offset:start_offset+length]
    for insn in md.disasm(chunk, start_offset):
        print(f"  0x{insn.address:04x}: {insn.mnemonic} {insn.op_str}")

def find_interesting_strings(data):
    print("\n=== Strings de interesse (video/codec/HDMI/cartao SD/bitrate) ===")
    keywords = [
        rb"[Hh][Dd][Mm][Ii]", rb"[Bb]it[Rr]ate", rb"[Cc]odec",
        rb"AVCHD", rb"MXF", rb"XF-?AVC", rb"4:2:2", rb"10.?bit",
        rb"[Ss][Dd]\s?[Cc]ard", rb"slot", rb"SLOT",
        rb"REC_FORMAT", rb"VIDEO_FORMAT", rb"recfmt",
    ]
    combined = re.compile(b"|".join(keywords))
    # extrai strings ASCII legiveis e seus offsets
    string_re = re.compile(rb"[\x20-\x7e]{6,}")
    hits = []
    for m in string_re.finditer(data):
        s = m.group()
        if combined.search(s):
            hits.append((m.start(), s))
    print(f"  Total de strings candidatas encontradas: {len(hits)}")
    for off, s in hits[:80]:
        try:
            txt = s.decode("ascii")
        except Exception:
            continue
        print(f"  0x{off:08x}: {txt}")
    return hits

if __name__ == "__main__":
    data = load()
    disasm_arm_vectors(data)
    idx = find_thumb_switch(data)
    if idx is not None:
        disasm_thumb_after(data, idx + 4)
    find_interesting_strings(data)
