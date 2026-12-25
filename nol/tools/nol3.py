#!/usr/bin/env python3
"""Referensi Python untuk lapisan NOL3 (sumber kebenaran untuk kode Go):

  NOL-AE2   AEAD duplex dengan rate 32 byte (2 lane), capacity 256 bit, permutasi NOL-P yang sama.
            Dua kali lebih banyak data per permutasi daripada NOL-AE (rate 16).
  join_ad   pengodean AD banyak bagian yang tidak ambigu: uvarint(jumlah) || (uvarint(panjang) || bagian)*
  NOL3      format stream: header 64 byte, kunci per file dari KDF (salt acak), key commitment,
            pivot (rotasi kunci satu arah) bertingkat, potongan dienkripsi NOL-AE2.
  NOL-TH    hash pohon: daun 16 KiB di-hash terpisah (bisa paralel), akar meng-hash nilai rantai daun.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nol  # noqa: E402

RATE2 = 32
TAG = 32
ALG_AE2 = 0x42    # 'B'
ALG_LEAF = 0x54   # 'T'
ALG_ROOT = 0x55   # 'U'
LEAF = 16384
CV = 48

# level -> (pivot setiap berapa potongan, ronde NOL-AE2). Makin tinggi makin ketat.
LEVELS = {1: (1024, 24), 2: (256, 24), 3: (64, 24), 4: (16, 28), 5: (1, 32)}
HEADER3 = 64


def _iv_rate(alg, rate, rounds, p1=0, p2=0, p3=0):
    b = b"NOL" + bytes([1, alg, rate, rounds, p1, p2, p3])
    return int.from_bytes(b + bytes(16 - len(b)), "little")


def _le(b):
    return int.from_bytes(b, "little")


# ---------------------------------------------------------------- NOL-AE2

def _start2(key, nonce, ad, rounds):
    if len(key) != 32 or len(nonce) != 16:
        raise ValueError("key 32 byte, nonce 16 byte")
    k0, k1 = _le(key[:16]), _le(key[16:])
    s = [_iv_rate(ALG_AE2, RATE2, rounds, 32, 16, TAG), _le(nonce), k0, k1]
    s = nol.perm(s, rounds)
    s[2] ^= k0
    s[3] ^= k1
    if ad:
        d = bytes(ad) + b"\x80"
        d += bytes((-len(d)) % RATE2)
        for i in range(0, len(d), RATE2):
            s[0] ^= _le(d[i:i + 16])
            s[1] ^= _le(d[i + 16:i + 32])
            s = nol.perm(s, rounds)
    s[3] ^= 1  # pemisah domain: AD selesai
    return s, k0, k1


def _finish2(s, k0, k1, rounds):
    s[2] ^= k0
    s[3] ^= k1
    s = nol.perm(s, rounds)
    return (s[2] ^ k0).to_bytes(16, "little") + (s[3] ^ k1).to_bytes(16, "little")


def _rate_bytes(s):
    return s[0].to_bytes(16, "little") + s[1].to_bytes(16, "little")


def _set_rate(s, b):
    s[0], s[1] = _le(b[:16]), _le(b[16:32])


def ae2_seal(key, nonce, ad, pt, rounds=nol.ROUNDS):
    s, k0, k1 = _start2(key, nonce, ad, rounds)
    pt = bytes(pt)
    out = bytearray()
    full = len(pt) // RATE2
    for i in range(full):
        blk = bytes(a ^ b for a, b in zip(_rate_bytes(s), pt[i * RATE2:(i + 1) * RATE2]))
        _set_rate(s, blk)
        out += blk
        s = nol.perm(s, rounds)
    last = pt[full * RATE2:]
    n = len(last)
    rb = _rate_bytes(s)
    ctl = bytes(a ^ b for a, b in zip(rb[:n], last))
    pad = bytearray(ctl + rb[n:])
    pad[n] ^= 0x80
    _set_rate(s, bytes(pad))
    out += ctl
    return bytes(out) + _finish2(s, k0, k1, rounds)


def ae2_open(key, nonce, ad, ct, rounds=nol.ROUNDS):
    if len(ct) < TAG:
        raise ValueError("ciphertext terlalu pendek")
    c, tag = bytes(ct[:-TAG]), bytes(ct[-TAG:])
    s, k0, k1 = _start2(key, nonce, ad, rounds)
    out = bytearray()
    full = len(c) // RATE2
    for i in range(full):
        cb = c[i * RATE2:(i + 1) * RATE2]
        out += bytes(a ^ b for a, b in zip(_rate_bytes(s), cb))
        _set_rate(s, cb)
        s = nol.perm(s, rounds)
    last = c[full * RATE2:]
    n = len(last)
    rb = _rate_bytes(s)
    out += bytes(a ^ b for a, b in zip(rb[:n], last))
    pad = bytearray(last + rb[n:])
    pad[n] ^= 0x80
    _set_rate(s, bytes(pad))
    if not nol._ct_eq(tag, _finish2(s, k0, k1, rounds)):
        raise ValueError("tag salah")
    return bytes(out)


# ---------------------------------------------------------------- AD banyak bagian

def _uvarint(x):
    out = bytearray()
    while x >= 0x80:
        out.append((x & 0x7F) | 0x80)
        x >>= 7
    out.append(x)
    return bytes(out)


def join_ad(parts):
    out = bytearray(_uvarint(len(parts)))
    for p in parts:
        out += _uvarint(len(p)) + bytes(p)
    return bytes(out)


# ---------------------------------------------------------------- NOL3

def _kdf(key, label, data=b""):
    return nol.mac(key, label + data, 32)


def nol3_keys(master, header32):
    """K0 dari master + 32 byte pertama header (magic..salt). Mengembalikan (K0, commit)."""
    k0 = _kdf(master, b"NOL3/kdf", header32)
    return k0, _kdf(k0, b"NOL3/commit")


def nol3_encrypt(master, parts, pt, level=3, log2chunk=16, salt=None):
    if level not in LEVELS or not 10 <= log2chunk <= 24:
        raise ValueError("level 1..5, log2chunk 10..24")
    salt = os.urandom(24) if salt is None else salt
    h32 = b"NOL3" + bytes([1, level, log2chunk, 0]) + salt
    k, commit = nol3_keys(master, h32)
    header = h32 + commit
    addig = nol.hash(header + join_ad(parts), 32)
    interval, rounds = LEVELS[level]
    chunk = 1 << log2chunk
    pt = bytes(pt)
    n = max(1, -(-len(pt) // chunk))
    out = bytearray(header)
    enc = None
    for i in range(n):
        if i % interval == 0:
            if i > 0:
                k = _kdf(k, b"NOL3/pivot")
            enc = _kdf(k, b"NOL3/enc")
        last = i == n - 1
        nonce = i.to_bytes(8, "big") + bytes([1 if last else 0]) + bytes(7)
        out += ae2_seal(enc, nonce, addig, pt[i * chunk:(i + 1) * chunk], rounds)
    return bytes(out)


def nol3_decrypt(master, parts, ct):
    ct = bytes(ct)
    if len(ct) < HEADER3 or ct[:4] != b"NOL3" or ct[4] != 1:
        raise ValueError("bukan NOL3")
    level, log2chunk = ct[5], ct[6]
    if level not in LEVELS or not 10 <= log2chunk <= 24 or ct[7] != 0:
        raise ValueError("header tidak didukung")
    k, commit = nol3_keys(master, ct[:32])
    if not nol._ct_eq(commit, ct[32:64]):
        raise ValueError("key salah (commitment tidak cocok)")
    addig = nol.hash(ct[:64] + join_ad(parts), 32)
    interval, rounds = LEVELS[level]
    full = (1 << log2chunk) + TAG
    body = ct[64:]
    out = bytearray()
    i, off = 0, 0
    while True:
        piece = body[off:off + full]
        off += len(piece)
        last = off >= len(body)
        if len(piece) < TAG:
            raise ValueError("terpotong")
        if i % interval == 0:
            if i > 0:
                k = _kdf(k, b"NOL3/pivot")
            enc = _kdf(k, b"NOL3/enc")
        nonce = i.to_bytes(8, "big") + bytes([1 if last else 0]) + bytes(7)
        out += ae2_open(enc, nonce, addig, piece, rounds)
        if last:
            return bytes(out)
        i += 1


# ---------------------------------------------------------------- NOL-TH

def _sponge(iv, data, outlen, rounds=nol.ROUNDS):
    s = [iv, 0, 0, 0]
    d = nol._pad(data)
    for i in range(0, len(d), 16):
        s[0] ^= _le(d[i:i + 16])
        s = nol.perm(s, rounds)
    out = b""
    while len(out) < outlen:
        out += s[0].to_bytes(16, "little")
        if len(out) < outlen:
            s = nol.perm(s, rounds)
    return out[:outlen]


def th(data, outlen=48):
    """NOL-TH: cv_i = sponge(IV 'T', i (8 byte LE) || daun_i, 48); akar = sponge(IV 'U', cv_0 || ... || cv_{n-1} ||
    jumlah daun (8 byte LE) || panjang total (8 byte LE), outlen). Panjang di akhir supaya akar bisa diserap sambil
    jalan (memori tetap); tetap tidak ambigu karena tiap cv 48 byte. Data kosong = satu daun kosong."""
    if not 1 <= outlen <= 255:
        raise ValueError("outlen 1..255")
    data = bytes(data)
    n = max(1, -(-len(data) // LEAF))
    leaf_iv = _iv_rate(ALG_LEAF, 16, nol.ROUNDS, CV, 0, 0)
    cvs = b"".join(_sponge(leaf_iv, i.to_bytes(8, "little") + data[i * LEAF:(i + 1) * LEAF], CV) for i in range(n))
    root_iv = _iv_rate(ALG_ROOT, 16, nol.ROUNDS, outlen, 0, 0)
    return _sponge(root_iv, cvs + n.to_bytes(8, "little") + len(data).to_bytes(8, "little"), outlen)


def selftest():
    import random
    R = random.Random(7)
    rnd = lambda n: bytes(R.getrandbits(8) for _ in range(n))
    key, nonce = rnd(32), rnd(16)
    for n in list(range(0, 70)) + [255]:
        ad, pt = rnd(R.randrange(0, 70)), rnd(n)
        ct = ae2_seal(key, nonce, ad, pt)
        assert len(ct) == n + 32 and ae2_open(key, nonce, ad, ct) == pt
        if n:
            bad = bytearray(ct); bad[R.randrange(len(ct))] ^= 1
            try:
                ae2_open(key, nonce, ad, bytes(bad)); raise AssertionError("tamper lolos")
            except ValueError:
                pass
    assert ae2_seal(key, nonce, b"", b"x") != nol.seal(key, nonce, b"", b"x")
    assert join_ad([b"ab", b"c"]) != join_ad([b"a", b"bc"]) and join_ad([]) != join_ad([b""])
    for lv in LEVELS:
        for size in (0, 1, 1024, 3000):
            p = rnd(size)
            c = nol3_encrypt(key, [b"v", b"x"], p, lv, 10)
            assert nol3_decrypt(key, [b"v", b"x"], c) == p
            for bad_parts in ([b"vx"], [b"v", b"x", b""]):
                try:
                    nol3_decrypt(key, bad_parts, c); raise AssertionError("AD salah lolos")
                except ValueError:
                    pass
    try:
        nol3_decrypt(rnd(32), [], nol3_encrypt(key, [], b"a", 1, 10)); raise AssertionError("key salah lolos")
    except ValueError as e:
        assert "commitment" in str(e)
    assert th(b"") != th(b"\x00") and th(b"a" * LEAF) != th(b"a" * (LEAF + 1))
    return True


if __name__ == "__main__":
    print("nol3 selftest:", selftest())
