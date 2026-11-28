#!/usr/bin/env python3
"""
Resolve o endereco-base do firmware C100 Mark II usando PONTEIROS DE POOL
LITERAL (a tecnica que este firmware realmente usa) e acha os xrefs de
codigo reais das strings de interesse.

Ideia:
- Firmware DryOS/ARM compilado com literal pools: o codigo faz
  LDR Rd,[PC,#imm] para carregar uma palavra de 32 bits proxima, e muitas
  dessas palavras sao ponteiros absolutos (para strings, funcoes, dados).
- Logo, o binario esta cheio de palavras LE de 32 bits que sao enderecos
  de runtime. Para a base correta B, muitas palavras W satisfazem
  (W - B) = offset valido no arquivo apontando para o inicio de uma string.

Passos:
1. Resolve base: histograma data-driven dos ponteiros + contagem de hits
   em inicio de string por base candidata.
2. Para cada string-alvo, acha as palavras de pool literal (= base+offset)
   em qualquer alinhamento.
3. Para cada local de pool, acha o LDR-literal (Thumb T1/T2) mais proximo
   que o referencia -> xref de codigo real.

Uso: resolve_base2.py <firmware_descriptografado>
"""
import sys
import numpy as np

def load(path):
    with open(path, "rb") as f:
        return f.read()

def string_starts(data, minlen=4):
    b = np.frombuffer(data, dtype=np.uint8)
    printable = ((b >= 0x20) & (b <= 0x7e)).astype(np.int8)
    n = len(b)
    d = np.diff(printable)
    run_starts = (np.nonzero(d == 1)[0] + 1).tolist()
    run_ends = (np.nonzero(d == -1)[0] + 1).tolist()
    if printable[0]:
        run_starts = [0] + run_starts
    if printable[-1]:
        run_ends = run_ends + [n]
    starts = set()
    for s, e in zip(run_starts, run_ends):
        if e - s >= minlen:
            starts.add(int(s))
    return starts

def all_words_le(data):
    """Todas as palavras LE de 32 bits em offsets alinhados a 4."""
    b = np.frombuffer(data, dtype=np.uint8)
    m = (len(b) // 4) * 4
    w = b[:m].reshape(-1, 4).astype(np.uint32)
    words = w[:, 0] | (w[:, 1] << 8) | (w[:, 2] << 16) | (w[:, 3] << 24)
    return words  # indice i -> offset 4*i

def resolve_base(data, starts):
    words = all_words_le(data)
    fsize = len(data)
    # candidatos data-driven: 1MB-aligned mais comuns na faixa de flash
    flashish = words[(words >= 0xE0000000)]
    if len(flashish):
        tops, counts = np.unique(flashish & 0xFFF00000, return_counts=True)
        order = np.argsort(-counts)[:8]
        print("Topo de enderecos de ponteiro mais comuns (faixa >=0xE0000000):")
        for i in order:
            print(f"  0x{int(tops[i]):08x} : {int(counts[i])} palavras")
    candidate_bases = [0xFC000000, 0xFC020000, 0xFE000000, 0xF8000000,
                       0xFF000000, 0x00000000, 0x80000000]
    # inclui tambem o top mais comum detectado
    if len(flashish):
        candidate_bases = list(dict.fromkeys([int(tops[order[0]])] + candidate_bases))
    print("\nValidacao de base (palavras de pool que apontam para inicio de string):")
    best = None
    for base in candidate_bases:
        off = words.astype(np.int64) - np.int64(base)
        valid = (off >= 0) & (off < fsize)
        ov = off[valid].tolist()
        hits = sum(1 for o in ov if o in starts)
        print(f"  base=0x{base:08x}: {int(valid.sum()):7d} no range, {hits:6d} hits em string-start")
        if best is None or hits > best[1]:
            best = (base, hits)
    return best[0], best[1]

# ---- LDR literal (Thumb) targets ----
def ldr_literal_target(data, off, base):
    """Se em 'off' ha um LDR-literal Thumb (T1 16b ou T2 32b), retorna o
    endereco de runtime alvo; senao None."""
    if off + 1 >= len(data):
        return None
    hw1 = data[off] | (data[off+1] << 8)
    pc = base + off + 4
    align_pc = pc & ~3
    # T1: 01001 Rt imm8  (hw & 0xF800)==0x4800
    if (hw1 & 0xF800) == 0x4800:
        imm8 = hw1 & 0xFF
        return align_pc + imm8 * 4
    # T2: hw1 & 0xFF7F == 0xF85F ; hw2: Rt(15:12) imm12(11:0) ; U = bit7 de hw1
    if off + 3 < len(data) and (hw1 & 0xFF7F) == 0xF85F:
        hw2 = data[off+2] | (data[off+3] << 8)
        imm12 = hw2 & 0x0FFF
        U = (hw1 >> 7) & 1
        return align_pc + imm12 if U else align_pc - imm12
    return None

def find_ldr_xrefs(data, base, pool_runtime_addr, pool_off, window=0x1000):
    """Procura, antes do pool, um LDR-literal que aponte para ele."""
    hits = []
    lo = max(0, pool_off - window)
    for off in range(lo, pool_off):
        tgt = ldr_literal_target(data, off, base)
        if tgt == pool_runtime_addr:
            hits.append(off)
    return hits

def main():
    path = sys.argv[1]
    data = load(path)
    print(f"Firmware: {path} ({len(data)} bytes)\n")
    starts = string_starts(data, minlen=4)
    print(f"Strings candidatas (>=4): {len(starts)}\n")

    base, hits = resolve_base(data, starts)
    print(f"\n==> Base provavel: 0x{base:08x} ({hits} hits em string-start)\n")

    targets = [
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].bitrate\x00",
        b"RecorderMovieMedia[RECORDER_RECSLOT_SUB].bitrate\x00",
        b"RecorderMovieMedia[RECORDER_RECSLOT_MAIN].number\x00",
        b"RecorderMovieMedia[RECORDER_RECSLOT_SUB].number\x00",
        b"VideoBitrate : %08lxH\x00",
        b"GetHdmiOutputFormat=0x%x\x00",
        b"HdmiConnectStatus=0x%x\x00",
    ]
    print("=== XREFS via pool literal ===")
    for t in targets:
        name = t.rstrip(b"\x00").decode(errors="replace")
        idx = data.find(t[:-1])  # procura sem exigir o \x00 final
        print(f"\n--- '{name}' ---")
        if idx == -1:
            print("  (string nao encontrada)")
            continue
        runtime_addr = base + idx
        ptr = runtime_addr.to_bytes(4, "little")
        print(f"  file_off=0x{idx:06x}  runtime=0x{runtime_addr:08x}  ptr_LE={ptr.hex()}")
        # acha ocorrencias do ponteiro (qualquer alinhamento)
        pool_locs = []
        start = 0
        while True:
            p = data.find(ptr, start)
            if p == -1:
                break
            pool_locs.append(p)
            start = p + 1
        if not pool_locs:
            print("  (nenhum ponteiro de 32 bits para essa string no binario)")
            continue
        print(f"  {len(pool_locs)} local(is) de pool com esse ponteiro:")
        for pl in pool_locs[:10]:
            xr = find_ldr_xrefs(data, base, runtime_addr, pl)
            xr_s = ", ".join(f"0x{x:06x}(rt 0x{base+x:08x})" for x in xr) if xr else "sem LDR-literal numa janela de 4KB antes"
            print(f"    pool@file_off=0x{pl:06x} (rt 0x{base+pl:08x})  LDR xref(s): {xr_s}")

if __name__ == "__main__":
    main()
