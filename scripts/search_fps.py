#!/usr/bin/env python3
"""Busca vocabulario de framerate alto / slow-motion no firmware da C100 II."""
import sys, re
BASE = 0xFC000000
def load(p):
    with open(p,"rb") as f: return f.read()
def main():
    data = load(sys.argv[1])
    sr = re.compile(rb"[\x20-\x7e]{3,}")
    groups = {
        "modos de formato (1080_/720_)": rb"1080_|720_|_LEVEL_|PSF|_HZ|_5994|_5000|_2997|_2398|_2400",
        "framerate alto / HFR / slow": rb"HFR|HighSpeed|High_Speed|SlowMotion|Slow_Motion|SLOWMOTION|overcrank|OverCrank|S&F|SlowFast|Slow&Fast|1194|11988|\b100P\b|\b120P\b|\b120p\b|\b100p\b|\b240\b|FrameRate|frame_rate|framerate|fps|FPS|PictureRate",
        "framerate explicito": rb"59\.94|29\.97|23\.98|\b60P\b|\b50P\b|\b60p\b|\b50p\b|119\.88|100\.00|120\.00",
    }
    comp = {k: re.compile(v) for k,v in groups.items()}
    seen = {k:set() for k in groups}
    hits = {k:[] for k in groups}
    for m in sr.finditer(data):
        s = m.group()
        for k,c in comp.items():
            if c.search(s):
                t = s.decode("ascii","replace")
                if t not in seen[k]:
                    seen[k].add(t); hits[k].append((m.start(),t))
    for k in groups:
        print(f"\n===== {k} ===== ({len(hits[k])}) =====")
        for off,t in hits[k][:60]:
            print(f"  0x{off:06x} (rt 0x{BASE+off:08x}): {t[:95]}")
if __name__=="__main__": main()
