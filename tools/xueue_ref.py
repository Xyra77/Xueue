#!/usr/bin/env python3
"""
Xueue - eksperimen kriptografi simetris yang dirancang dari nol (dulu bernama NOL).

STATUS: EKSPERIMENTAL. Belum ada pihak lain yang mencoba menyerangnya.
Jangan dipakai buat melindungi data beneran. Klaim keamanan di bawah adalah
TARGET DESAIN, bukan bukti.

Komponen
  XUE-P   permutasi 512-bit = 4 lane x 128 bit.
          satu ronde:  (1) lane3 ^= RC[r]
                       (2) S-box 4-bit pada tiap kolom (bit ke-k dari 4 lane), bitsliced
                       (3) difusi per lane:  x ^= rotr(x,s1)^rotr(x,s2)^rotr(x,s3)^rotr(x,s4)
          - S-box  : dicari sendiri lewat sampling acak + seleksi: optimal (diff. uniformity 4,
                     linearity 8), branch number diferensial 3, tanpa titik tetap.
          - difusi : 5 suku (bobot ganjil) => selalu bisa dibalik; rotasi tiap lane beda,
                     dipilih lewat pencarian (syarat Sidon + difusi penuh 3 ronde).
          - RC[r]  : 128 bit pecahan dari akar kuadrat bilangan prima ke-(r+1).
          - ronde  : 24
  XUE-H   hash sponge: rate 128 bit, capacity 384 bit, pad 10*, output default 48 byte.
  XUE-AE  AEAD duplex: key 256 bit, nonce 128 bit, tag 256 bit, rate 128 bit.
          Pola mode sengaja standar (duplex + key di awal dan akhir): mode itu bagian yang
          paling gampang salah, jadi yang dibuat dari nol cuma permutasinya.

Target klaim (belum terbukti)
  - pencarian kunci: 2^256 klasik, 2^128 dengan Grover (model Q1: query klasik, komputasi kuantum)
  - tabrakan/preimage generik: batas capacity 384 bit => 2^192 klasik
  - tidak ada trail diferensial/linear 24 ronde yang lebih baik dari batas yang diukur analyze.py

Cara menyerang: python3 analyze.py all   (lalu coba nyerang sendiri; parameter `rounds`
bisa dikecilkan di hash()/seal() buat tantangan versi ronde-tereduksi).
"""
import sys
from math import isqrt

W = 128
M = (1 << W) - 1
RATE = 16
# Prefix 3 byte di awal setiap IV. b"XUE" = keluarga Xueue (default); b"NOL" = keluarga NOL lama
# (hanya untuk membangkitkan vektor kompatibilitas). Mengganti prefix mengubah SEMUA keluaran.
PREFIX = b"XUE"
ROUNDS = 24

SBOX = [1, 2, 6, 13, 10, 12, 15, 3, 11, 5, 8, 14, 7, 0, 4, 9]
SBOX_INV = [SBOX.index(v) for v in range(16)]
SHIFTS = [(11, 14, 41, 116), (13, 84, 96, 105), (29, 32, 55, 92), (63, 67, 98, 117)]


def _primes(k):
    ps, c = [], 2
    while len(ps) < k:
        if all(c % p for p in ps if p * p <= c):
            ps.append(c)
        c += 1
    return ps


RC = [isqrt(p << (2 * W)) & M for p in _primes(64)]


def _anf_table(tbl):
    """ANF tiap bit output S-box: daftar monomial (bitmask subset dari 4 bit input)."""
    out = []
    for i in range(4):
        f = [(tbl[v] >> i) & 1 for v in range(16)]
        mons = []
        for m in range(16):
            c = 0
            for v in range(16):
                if v & m == v:
                    c ^= f[v]
            if c:
                mons.append(m)
        out.append(mons)
    return out


_ANF = _anf_table(SBOX)
_ANF_INV = _anf_table(SBOX_INV)


def _sub(x, anf):
    mono = [0] * 16
    mono[0] = M
    for m in range(1, 16):
        low = m & -m
        j = low.bit_length() - 1
        rest = m ^ low
        mono[m] = x[j] if not rest else mono[rest] & x[j]
    out = []
    for mons in anf:
        v = 0
        for m in mons:
            v ^= mono[m]
        out.append(v)
    return out


def _rotr(x, n):
    n %= W
    return ((x >> n) | (x << (W - n))) & M if n else x


def _lin(x):
    out = []
    for xi, sh in zip(x, SHIFTS):
        y = xi
        for s in sh:
            y ^= _rotr(xi, s)
        out.append(y)
    return out


def _lin_inv(x):
    # q(w) = 1 + sum w^s berbobot ganjil => q^128 = 1 di GF(2)[w]/(w^128+1),
    # jadi q^-1 = q^127 = prod_{k=0..6} q(w^(2^k))  (Frobenius).
    out = []
    for xi, sh in zip(x, SHIFTS):
        for k in range(7):
            y = xi
            for s in sh:
                y ^= _rotr(xi, s << k)
            xi = y
        out.append(xi)
    return out


def _round(x, r):
    x = list(x)
    x[3] ^= RC[r]
    return _lin(_sub(x, _ANF))


def _round_inv(x, r):
    x = _sub(_lin_inv(x), _ANF_INV)
    x[3] ^= RC[r]
    return x


def perm(s, rounds=ROUNDS):
    s = list(s)
    for r in range(rounds):
        s = _round(s, r)
    return s


def perm_inv(s, rounds=ROUNDS):
    s = list(s)
    for r in reversed(range(rounds)):
        s = _round_inv(s, r)
    return s


# ---------------------------------------------------------------- hash

def _iv(alg, rounds, p1=0, p2=0, p3=0):
    b = PREFIX + bytes([1, alg, RATE, rounds, p1, p2, p3])
    return int.from_bytes(b + bytes(16 - len(b)), "little")


def _pad(b):
    b = bytes(b) + b"\x80"
    return b + bytes((-len(b)) % RATE)


def hash(data, outlen=48, rounds=ROUNDS):
    if not 1 <= outlen <= 255:
        raise ValueError("outlen harus 1..255")
    s = [_iv(0x48, rounds, outlen), 0, 0, 0]
    d = _pad(data)
    for i in range(0, len(d), RATE):
        s[0] ^= int.from_bytes(d[i:i + RATE], "little")
        s = perm(s, rounds)
    out = b""
    while True:
        out += s[0].to_bytes(RATE, "little")
        if len(out) >= outlen:
            return out[:outlen]
        s = perm(s, rounds)


def xof(data, outlen, rounds=ROUNDS):
    """XUE-XOF: sponge yang sama dengan XUE-H, IV alg 'X' (0x58), keluaran sepanjang apa pun.
    Keluaran pendek adalah awalan dari keluaran panjang."""
    s = [_iv(0x58, rounds), 0, 0, 0]
    d = _pad(data)
    for i in range(0, len(d), RATE):
        s[0] ^= int.from_bytes(d[i:i + RATE], "little")
        s = perm(s, rounds)
    out = b""
    while len(out) < outlen:
        out += s[0].to_bytes(RATE, "little")
        if len(out) < outlen:
            s = perm(s, rounds)
    return out[:outlen]


def mac(key, data, outlen=32, rounds=ROUNDS):
    """XUE-MAC: sponge berkunci. Key 32 byte di capacity (lane 1 = key[0:16], lane 2 = key[16:32]),
    IV alg 'M' (0x4D) di rate, lalu P, serap pesan (pad 10*), peras outlen byte (1..255)."""
    if len(key) != 32:
        raise ValueError("key harus 32 byte")
    if not 1 <= outlen <= 255:
        raise ValueError("outlen harus 1..255")
    s = [_iv(0x4D, rounds, outlen, 32), int.from_bytes(key[:16], "little"), int.from_bytes(key[16:], "little"), 0]
    s = perm(s, rounds)
    d = _pad(data)
    for i in range(0, len(d), RATE):
        s[0] ^= int.from_bytes(d[i:i + RATE], "little")
        s = perm(s, rounds)
    out = b""
    while len(out) < outlen:
        out += s[0].to_bytes(RATE, "little")
        if len(out) < outlen:
            s = perm(s, rounds)
    return out[:outlen]


# ---------------------------------------------------------------- AEAD

def _ct_eq(a, b):
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


def _start(key, nonce, ad, rounds):
    if len(key) != 32 or len(nonce) != 16:
        raise ValueError("key harus 32 byte, nonce 16 byte")
    k0 = int.from_bytes(key[:16], "little")
    k1 = int.from_bytes(key[16:], "little")
    s = [_iv(0x41, rounds, 32, 16, 32), k0, k1, int.from_bytes(nonce, "little")]
    s = perm(s, rounds)
    s[2] ^= k0
    s[3] ^= k1
    if ad:
        d = _pad(ad)
        for i in range(0, len(d), RATE):
            s[0] ^= int.from_bytes(d[i:i + RATE], "little")
            s = perm(s, rounds)
    s[3] ^= 1  # pemisah domain: AD selesai
    return s, k0, k1


def _finish(s, k0, k1, rounds):
    s[1] ^= k0
    s[2] ^= k1
    s = perm(s, rounds)
    return ((s[2] ^ k0).to_bytes(16, "little") + (s[3] ^ k1).to_bytes(16, "little"))


def seal(key, nonce, ad, pt, rounds=ROUNDS):
    """return ciphertext || tag(32 byte). nonce JANGAN dipakai ulang dengan key yang sama."""
    s, k0, k1 = _start(key, nonce, bytes(ad), rounds)
    d = bytes(pt)
    out = bytearray()
    full = len(d) // RATE
    for i in range(full):
        s[0] ^= int.from_bytes(d[i * RATE:(i + 1) * RATE], "little")
        out += s[0].to_bytes(RATE, "little")
        s = perm(s, rounds)
    last = d[full * RATE:]
    s[0] ^= int.from_bytes(last + b"\x80" + bytes(RATE - len(last) - 1), "little")
    out += s[0].to_bytes(RATE, "little")[:len(last)]
    return bytes(out) + _finish(s, k0, k1, rounds)


def open_(key, nonce, ad, ct, rounds=ROUNDS):
    """return plaintext, atau ValueError kalau tag salah (plaintext tidak dilepas)."""
    if len(ct) < 32:
        raise ValueError("ciphertext terlalu pendek")
    c, tag = bytes(ct[:-32]), bytes(ct[-32:])
    s, k0, k1 = _start(key, nonce, bytes(ad), rounds)
    out = bytearray()
    full = len(c) // RATE
    for i in range(full):
        cb = int.from_bytes(c[i * RATE:(i + 1) * RATE], "little")
        out += (s[0] ^ cb).to_bytes(RATE, "little")
        s[0] = cb
        s = perm(s, rounds)
    last = c[full * RATE:]
    n = len(last)
    sb = s[0].to_bytes(RATE, "little")
    out += bytes(a ^ b for a, b in zip(sb[:n], last))
    pad = bytes(n) + b"\x80" + bytes(RATE - n - 1)
    s[0] = int.from_bytes(last + sb[n:], "little") ^ int.from_bytes(pad, "little")
    if not _ct_eq(tag, _finish(s, k0, k1, rounds)):
        raise ValueError("tag salah")
    return bytes(out)


# ---------------------------------------------------------------- selftest

def selftest(verbose=True):
    import random
    R = random.Random(20260101)
    rnd = lambda n: bytes(R.getrandbits(8) for _ in range(n))
    ok = lambda c, m: (print(("  ok   " if c else "  GAGAL ") + m) if verbose else None) or c
    res = []
    res.append(ok(sorted(SBOX) == list(range(16)), "S-box permutasi"))
    st = [R.getrandbits(W) for _ in range(4)]
    cols = []
    for k in range(W):
        v = sum(((st[i] >> k) & 1) << i for i in range(4))
        cols.append(SBOX[v])
    ref = [sum(((cols[k] >> i) & 1) << k for k in range(W)) for i in range(4)]
    res.append(ok(_sub(st, _ANF) == ref, "S-box bitsliced == tabel"))
    res.append(ok(_lin_inv(_lin(st)) == st, "difusi bisa dibalik (L^-1 o L = id)"))
    res.append(ok(all(perm_inv(perm(st, r), r) == st for r in (1, 2, 5, ROUNDS)), "perm_inv(perm(x)) = x"))
    res.append(ok(perm([0, 0, 0, 0]) != [0, 0, 0, 0], "P(0) != 0"))
    res.append(ok(hash(b"abc") != hash(b"abd") and hash(b"abc", 32) != hash(b"abc", 48)[:32], "hash: input & panjang output terpisah"))
    key, nonce = rnd(32), rnd(16)
    good = True
    for n in list(range(0, 70)) + [255]:
        ad, pt = rnd(R.randrange(0, 40)), rnd(n)
        ct = seal(key, nonce, ad, pt)
        good &= len(ct) == n + 32 and open_(key, nonce, ad, ct) == pt
    res.append(ok(good, "seal/open round-trip (panjang 0..69, 255, AD acak)"))
    ct = seal(key, nonce, b"ad", b"pesan rahasia panjang lebih dari satu blok.")
    bad = 0
    for i in range(len(ct)):
        t = bytearray(ct); t[i] ^= 1 << (i % 8)
        try:
            open_(key, nonce, b"ad", bytes(t))
        except ValueError:
            bad += 1
    res.append(ok(bad == len(ct), "ubah 1 bit di ciphertext/tag mana pun => ditolak"))
    rej = 0
    for k2, n2, a2 in ((bytes([key[0] ^ 1]) + key[1:], nonce, b"ad"), (key, bytes([nonce[0] ^ 1]) + nonce[1:], b"ad"), (key, nonce, b"ae")):
        try:
            open_(k2, n2, a2, ct)
        except ValueError:
            rej += 1
    res.append(ok(rej == 3, "key/nonce/AD salah => ditolak"))
    res.append(ok(seal(key, nonce, b"", b"x") != seal(key, rnd(16), b"", b"x"), "nonce beda => keluaran beda"))
    if verbose:
        print("  vektor uji (self-consistency, bukan vektor resmi):")
        print("   hash('') =", hash(b"").hex())
        print("   hash('abc') =", hash(b"abc").hex())
        k = bytes(range(32)); n = bytes(range(16))
        print("   seal(key=00..1f, nonce=00..0f, ad='ad', pt='halo') =", seal(k, n, b"ad", b"halo").hex())
    return all(res)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "hash":
        with open(sys.argv[2], "rb") as f:
            print(hash(f.read()).hex())
    else:
        print("Xueue selftest")
        sys.exit(0 if selftest() else 1)
