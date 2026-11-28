#!/usr/bin/env python3
"""Busca vocabulario de formato de video no firmware da C100 Mark II:
chroma (422/420/444), resolucao (4K/2160/3840/1920), codec/perfil, bit-depth.
Uso: search_formats.py <firmware>
"""
import sys, re
BASE = 0xFC000000

def load(p):
    with open(p,"rb") as f: return f.read()

def main():
    data = load(sys.argv[1])
    # extrai strings ASCII legiveis com offsets
    string_re = re.compile(rb"[\x20-\x7e]{3,}")
    groups = {
        "chroma 4:2:2 / 422": rb"4:2:2|4_2_2|422|YCbCr422|YCC422|UYVY|YUV422",
        "chroma 4:2:0 / 420": rb"4:2:0|4_2_0|420|YUV420",
        "chroma 4:4:4 / RGB": rb"4:4:4|444|RGB444|YCbCr444",
        "resolucao 4K/UHD": rb"4096|3840|2160|\bUHD\b|\b4K\b|DCI",
        "resolucao HD": rb"1920|1080|1280|\b720\b",
        "codec/perfil": rb"AVCHD|MPEG|H\.?264|H\.?265|HEVC|AVC|XF-?AVC|MXF|ProRes|Intra|High422|High10|Main10|Profile|profile",
        "bit depth": rb"10[ _-]?bit|8[ _-]?bit|10bit|8bit|bitdepth|BitDepth",
        "bitrate/codec interno": rb"[Bb]it[Rr]ate|[Rr]ecBitRate|recdp|RECFMT|RecFmt|VideoFormat|VIDEO_FORMAT|MovieFormat|EncFmt|codec|Codec",
        "hdmi": rb"[Hh][Dd][Mm][Ii]|YCbCr|OutputFormat|422|444",
    }
    comp = {k: re.compile(v) for k,v in groups.items()}
    hits = {k: [] for k in groups}
    seen = {k:set() for k in groups}
    for m in string_re.finditer(data):
        s = m.group()
        for k,c in comp.items():
            if c.search(s):
                txt = s.decode("ascii","replace")
                if txt not in seen[k]:
                    seen[k].add(txt)
                    hits[k].append((m.start(), txt))
    for k in groups:
        print(f"\n===== {k} ===== ({len(hits[k])} strings distintas) =====")
        for off, txt in hits[k][:40]:
            print(f"  0x{off:06x} (rt 0x{BASE+off:08x}): {txt[:90]}")

if __name__=="__main__":
    main()
