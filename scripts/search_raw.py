#!/usr/bin/env python3
"""Mapeia vocabulario de RAW/Bayer/captura/LiveView no firmware da C100 II."""
import sys, re
BASE=0xFC000000
def load(p):
    with open(p,"rb") as f: return f.read()
def main():
    data=load(sys.argv[1])
    sr=re.compile(rb"[\x20-\x7e]{4,}")
    groups={
        "RAW / Bayer": rb"\bRAW\b|[Rr]aw[CcAaBbDdSsWwFfPpOoEe_ ]|BAYER|[Bb]ayer|RGGB|GRBG|CFA|OpticalBlack|OBClamp|\bOB\b|DarkFrame|darkframe|[Dd]efectPix|[Ww]hiteBalanceRaw",
        "ADC / sensor data": rb"\bADC\b|Adc|SensorData|SensorRaw|SensorCapture|GetSensor|SensorWork|EEPROM|PixelData|LineData|HeaderPixel|OB_",
        "LiveView / LV / display buffer": rb"[Ll]ive[Vv]iew|\bLV\b|LvBuf|VRAM|Vram|YUVBuf|DispBuf|FramBuf|FrameBuffer|ImgBuf|PathBuf",
        "captura (Duke/vicp/Esm)": rb"[Cc]apture|Capt|Duke|DUKE|[Vv]icp|VICP|\bEsm\b|ESM|Encode|EncRaw|JpegCore|Jpeg|JPEG|QScale|QTable|Codec",
        "DNG / TIFF / container raw": rb"DNG|CinemaDNG|TIFF|Tiff|\.dng|CRAW|CR2|MLV|container|Container",
    }
    comp={k:re.compile(v) for k,v in groups.items()}
    seen={k:set() for k in groups}; hits={k:[] for k in groups}
    for m in sr.finditer(data):
        s=m.group()
        for k,c in comp.items():
            if c.search(s):
                t=s.decode("ascii","replace")
                if t not in seen[k]: seen[k].add(t); hits[k].append((m.start(),t))
    for k in groups:
        print(f"\n===== {k} ===== ({len(hits[k])}) =====")
        for off,t in hits[k][:55]:
            print(f"  0x{off:06x} (rt 0x{BASE+off:08x}): {t[:92]}")
if __name__=="__main__": main()
