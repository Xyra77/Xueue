#!/usr/bin/env python3
"""Neural distinguisher gaya Gohr (CRYPTO 2019), hanya numpy.

Data dari: go run ./cmd/xueueanalyze -target speck|ae2|perm -r R -samples N -seed S -o file neuralgen
Setiap sampel: 1 byte label (1 = pasangan dengan beda tetap, 0 = pasangan acak) + fitur bit yang dipadatkan.

Jaringan: MLP (ReLU), Adam, early stopping pada 5% data latih. Angka yang dilaporkan HANYA dari berkas uji
terpisah (benih acak lain, tidak pernah dipakai untuk melatih atau memilih model). Signifikansi: z = (akurasi - 0,5)
/ sqrt(0,25 / N_uji); akurasi 50% berarti jaringan tidak bisa membedakan cipher dari acak.

  python3 tools/neural_distinguisher.py --train latih.bin --test uji.bin --bits 768
"""
import argparse
import json
import math
import sys
import time

import numpy as np


def load(path, bits):
    rec = 1 + bits // 8
    raw = np.fromfile(path, dtype=np.uint8)
    if raw.size % rec:
        sys.exit(f"{path}: ukuran tidak cocok dengan {bits} bit fitur")
    raw = raw.reshape(-1, rec)
    return raw[:, 1:], raw[:, 0].astype(np.float32)


def unpack(xp):
    return np.unpackbits(xp, axis=1).astype(np.float32) * 2.0 - 1.0


class MLP:
    def __init__(self, sizes, rng):
        self.W, self.b = [], []
        for a, c in zip(sizes[:-1], sizes[1:]):
            self.W.append((rng.standard_normal((a, c)) * math.sqrt(2.0 / a)).astype(np.float32))
            self.b.append(np.zeros(c, np.float32))
        self.m = [np.zeros_like(p) for p in self.W + self.b]
        self.v = [np.zeros_like(p) for p in self.W + self.b]
        self.t = 0

    def forward(self, x):
        acts = [x]
        for i, (w, b) in enumerate(zip(self.W, self.b)):
            x = x @ w + b
            if i < len(self.W) - 1:
                x = np.maximum(x, 0)
            acts.append(x)
        return acts

    def logits(self, x):
        return self.forward(x)[-1][:, 0]

    def step(self, x, y, lr, wd):
        acts = self.forward(x)
        z = acts[-1][:, 0]
        p = 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))
        loss = float(np.mean(np.logaddexp(0, z) - y * z))
        g = ((p - y) / len(y)).astype(np.float32)[:, None]
        gw, gb = [None] * len(self.W), [None] * len(self.W)
        for i in reversed(range(len(self.W))):
            gw[i] = acts[i].T @ g + wd * self.W[i]
            gb[i] = g.sum(0)
            if i > 0:
                g = (g @ self.W[i].T) * (acts[i] > 0)
        self.t += 1
        b1, b2, eps = 0.9, 0.999, 1e-8
        params = self.W + self.b
        grads = gw + gb
        for j, (pp, gg) in enumerate(zip(params, grads)):
            self.m[j] = b1 * self.m[j] + (1 - b1) * gg
            self.v[j] = b2 * self.v[j] + (1 - b2) * gg * gg
            mh = self.m[j] / (1 - b1 ** self.t)
            vh = self.v[j] / (1 - b2 ** self.t)
            pp -= (lr * mh / (np.sqrt(vh) + eps)).astype(np.float32)
        return loss

    def snapshot(self):
        return [w.copy() for w in self.W], [b.copy() for b in self.b]

    def restore(self, snap):
        self.W, self.b = [w.copy() for w in snap[0]], [b.copy() for b in snap[1]]


def accuracy(net, xp, y, batch=8192):
    hit = 0
    for i in range(0, len(y), batch):
        z = net.logits(unpack(xp[i:i + batch]))
        hit += int(np.sum((z > 0) == (y[i:i + batch] > 0.5)))
    return hit / len(y)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--bits", type=int, required=True)
    ap.add_argument("--hidden", default="256,256")
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--wd", type=float, default=1e-5)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)
    xtr, ytr = load(a.train, a.bits)
    xte, yte = load(a.test, a.bits)
    nval = max(1000, len(ytr) // 20)
    xva, yva = xtr[-nval:], ytr[-nval:]
    xtr, ytr = xtr[:-nval], ytr[:-nval]
    net = MLP([a.bits] + [int(h) for h in a.hidden.split(",")] + [1], rng)
    best, best_acc, t0 = None, -1.0, time.time()
    for ep in range(a.epochs):
        lr = a.lr * (0.7 ** max(0, ep - 2))
        perm = rng.permutation(len(ytr))
        losses = []
        for i in range(0, len(perm), a.batch):
            idx = perm[i:i + a.batch]
            losses.append(net.step(unpack(xtr[idx]), ytr[idx], lr, a.wd))
        va = accuracy(net, xva, yva)
        if va > best_acc:
            best_acc, best = va, net.snapshot()
        print(f"  epoch {ep + 1:2d}  loss {np.mean(losses):.4f}  akurasi validasi {va:.4f}  ({time.time() - t0:.0f} s)",
              file=sys.stderr, flush=True)
    net.restore(best)
    acc = accuracy(net, xte, yte)
    n = len(yte)
    z = (acc - 0.5) / math.sqrt(0.25 / n)
    p = 0.5 * math.erfc(z / math.sqrt(2))
    res = dict(label=a.label, train=len(ytr), test=n, acc=round(acc, 5), z=round(z, 2), p=p,
               verdict="TERBEDAKAN" if z > 5 else "tidak terbedakan (seperti acak)", seconds=round(time.time() - t0))
    print(json.dumps(res))


if __name__ == "__main__":
    main()
