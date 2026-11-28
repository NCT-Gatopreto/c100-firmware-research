#!/usr/bin/env python3
"""Mapeia vocabulario do driver de sensor/VIN e do modo de leitura, no firmware."""
import sys, re
BASE=0xFC000000
def load(p):
    with open(p,"rb") as f: return f.read()
def main():
    data=load(sys.argv[1])
    sr=re.compile(rb"[\x20-\x7e]{4,}")
    groups={
        "sensor driver": rb"[Ss]ensor|CMOS|Cmos|Imager|IMAGER|AFE|Afe|CcdDrv|ImgDrv|SSG|imager",
        "modo de leitura/scan": rb"[Rr]ead[Oo]ut|ScanMode|SCANMODE|scan_mode|[Cc]rop|CROP|[Bb]inning|[Ss]ub.?sample|2x2|FullScan|FULL_SCAN|HighSpeed|High_Speed|OverSampl|oversampl|[Dd]ecimat|[Tt]hinning|THIN|drive_mode|DriveMode",
        "VIN / caminho de video": rb"[Vv]in[A-Z_]|VIN_|video_path|VideoPath|VideoIn|VideoInput|Capture|CAPTURE|DCDS|[Vv]icp|Duke|Esm|ESM",
        "timing / VD-HD / clock": rb"\bVD\b|\bHD\b|VD_|HD_|VCLK|PCLK|SyncRate|PictureRate|SystemFreq|SystemFrequency|FrameRateSystem|59HZ|50HZ",
        "sensor framerate opt": rb"zSensor_FrameRate|FrameRate_120|FrameRate_60|FrameRate_59|SensorMode|Sensor_Mode|sensor_mode|SensorDrive",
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
        for off,t in hits[k][:50]:
            print(f"  0x{off:06x} (rt 0x{BASE+off:08x}): {t[:92]}")
if __name__=="__main__": main()
