#!/usr/bin/env python3
"""
Recupera a chave XOR repetida (0x1040 bytes) do firmware da Canon C100 Mark II
e descriptografa o arquivo.

Baseado em:
- Fórum Magic Lantern: camcorders DIGIC DV II/III (HV30, HF100, HFS21, XF305,
  XF105, C300 original) usam XOR com chave de 0x1040 bytes.
- Confirmado estatisticamente para a C100 Mark II: taxa de bytes zero em
  (byte[i] XOR byte[i+0x1040]) sobe de ~0.4% (aleatório) para ~12% nesse
  período especifico.
- Chave recuperada assumindo que grandes trechos do firmware original são
  preenchidos com zero (0 XOR chave = chave).
- Resultado confirmado: entropia cai de ~7.97 para ~6.8, e aparecem
  instruções ARM/Thumb-2 reconhecíveis (ADR/ORR/BX para modo Thumb, "B ."
  de tabela de vetores) e >100 mil strings de debug do DryOS.
"""
import sys
from collections import Counter

PERIOD = 0x1040  # 4160 bytes

def recover_key(data, period=PERIOD):
    key = bytearray(period)
    confidences = []
    for r in range(period):
        counter = Counter()
        idx = r
        while idx < len(data):
            counter[data[idx]] += 1
            idx += period
        most_common_byte, count = counter.most_common(1)[0]
        total = sum(counter.values())
        key[r] = most_common_byte
        confidences.append(count / total)
    return bytes(key), sum(confidences) / len(confidences)

def decrypt(data, key):
    period = len(key)
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ key[i % period]
    return bytes(out)

def main():
    in_path = sys.argv[1] if len(sys.argv) > 1 else "firmware/VKI7.FIM"
    key_out = sys.argv[2] if len(sys.argv) > 2 else "firmware/VKI7_recovered_xor_key_0x1040bytes.bin"
    dec_out = sys.argv[3] if len(sys.argv) > 3 else "firmware/VKI7_decrypted.bin"

    with open(in_path, "rb") as f:
        data = f.read()

    print(f"Lendo {in_path} ({len(data)} bytes)")
    key, avg_conf = recover_key(data)
    print(f"Confianca media da chave recuperada: {avg_conf:.4f} (esperado ~0.004 se fosse aleatorio)")

    with open(key_out, "wb") as f:
        f.write(key)
    print(f"Chave salva em {key_out}")

    decrypted = decrypt(data, key)
    with open(dec_out, "wb") as f:
        f.write(decrypted)
    print(f"Firmware descriptografado salvo em {dec_out}")

if __name__ == "__main__":
    main()
