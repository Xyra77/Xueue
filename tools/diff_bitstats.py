#!/usr/bin/env python3
"""Pemeriksa silang klasik untuk data neuralgen: bias tiap bit fitur antara pasangan berbeda-tetap dan pasangan
acak. z maksimum dibandingkan ambang Bonferroni (jumlah bit diuji), jadi hasil positif tidak muncul karena kebetulan
dari banyaknya bit. Metode ini sengaja berbeda dari jaringan saraf: bila keduanya sepakat, hasilnya lebih bisa dipercaya.

  python3 tools/diff_bitstats.py --data uji.bin --bits 768 [--only-xor 512]
"""
import argparse, math, sys
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("--data", required=True); ap.add_argument("--bits", type=int, required=True)
ap.add_argument("--label", default="")
a = ap.parse_args()
rec = 1 + a.bits // 8
raw = np.fromfile(a.data, dtype=np.uint8).reshape(-1, rec)
y = raw[:, 0].astype(bool)
ones = np.zeros(a.bits); ones0 = np.zeros(a.bits)
for i in range(0, len(y), 100000):
    b = np.unpackbits(raw[i:i + 100000, 1:], axis=1).astype(np.float64)
    yy = y[i:i + 100000]
    ones += b[yy].sum(0); ones0 += b[~yy].sum(0)
n1, n0 = y.sum(), (~y).sum()
p1, p0 = ones / n1, ones0 / n0
p = (ones + ones0) / (n1 + n0)
se = np.sqrt(p * (1 - p) * (1 / n1 + 1 / n0)) + 1e-12
z = (p1 - p0) / se
thr = __import__("statistics").NormalDist().inv_cdf(1 - 0.0005 / a.bits)  # alfa 0,001 dua sisi, Bonferroni
k = int(np.sum(np.abs(z) > thr))
print(f"{a.label}: n={len(y)}  |z| maks {np.abs(z).max():.2f}  ambang {thr:.2f}  bit melewati ambang {k}/{a.bits}  "
      f"=> {'TERBEDAKAN' if k else 'tidak terbedakan'}")
