"""Referensi Python XUE3 / XRC3: mode standar Xueue (sumber kebenaran; lihat SPEC.md bagian 16).

Semua kerahasiaan dan keaslian dipegang primitif standar: AES-256-GCM, HKDF-SHA-512, SHA-512, SHA3-256, Argon2id
(RFC 9106), X25519 + ML-KEM-768. XUE-AE2 hanya lapisan tambahan opsional (flag bit2) di dalam AES-256-GCM.
Butuh paket `cryptography` dan `argon2-cffi`.

    header (16) = "XUE3" | 1 | level | log2c | flags | t | p | mlog | 0 x 5      flags: bit0 pad, bit1 password, bit2 lapisan XUE
    file        = header || salt (32) || commit (32) || potongan...
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xueue_stream as st  # noqa: E402
import xueue_secure as sec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from argon2.low_level import hash_secret_raw, Type  # noqa: E402

MAGIC, RMAGIC = b"XUE3", b"XRC3"
F_PAD, F_PW, F_XUE = 1, 2, 4
LEVELS = sec.LEVELS2


def header(level, log2c, flags, t=0, p=0, mlog=0):
    return MAGIC + bytes([1, level, log2c, flags, t, p, mlog]) + bytes(5)


def argon2id(password, salt, t, mlog, p, n=32):
    return hash_secret_raw(password, salt, t, 1 << mlog, p, n, Type.ID)


def keys(master, h16, salt, xue):
    prk = sec.hkdf_extract(salt, master)
    k = sec.hkdf_expand(prk, b"XUE3/key" + h16, 32)
    commit = sec.hkdf_expand(prk, b"XUE3/commit" + h16, 32)
    kx = sec.hkdf_expand(prk, b"XUE3/xue" + h16, 32) if xue else None
    return k, kx, commit


def ad_digest(hdr80, parts):
    return hashlib.sha512(hdr80 + st.join_ad(parts)).digest()[:32]


class Chain:
    def __init__(self, k, kx, level):
        self.k, self.kx = k, kx
        self.interval, self.rounds = LEVELS[level]

    def chunk(self, i):
        if i % self.interval == 0:
            if i > 0:
                self.k = sec.hkdf_expand(self.k, b"XUE3/pivot", 32)
                if self.kx:
                    self.kx = sec.hkdf_expand(self.kx, b"XUE3/xpivot", 32)
            self.es = sec.hkdf_expand(self.k, b"XUE3/enc", 32)
            self.ex = sec.hkdf_expand(self.kx, b"XUE3/xenc", 32) if self.kx else None
        return self.es, self.ex


def nonces(i, last):
    f = bytes([1 if last else 0])
    return i.to_bytes(8, "big") + f + bytes(3), i.to_bytes(8, "big") + f + bytes(7)


def encrypt(master, data, level=3, log2c=16, flags=0, salt=None, ad=(), kdf=(0, 0, 0)):
    if level == 6:
        flags |= F_PAD
    h16 = header(level, log2c, flags, *kdf)
    k, kx, commit = keys(master, h16, salt, flags & F_XUE)
    hdr = h16 + salt + commit
    adg = ad_digest(hdr, list(ad))
    ch = Chain(k, kx, level)
    lay = sec.frame_layout(len(data), log2c, flags & F_PAD)
    out, pos = [hdr], 0
    for i, (dl, fl) in enumerate(lay):
        frame = dl.to_bytes(4, "little") + data[pos:pos + dl] + bytes(fl - 4 - dl)
        pos += dl
        es, ex = ch.chunk(i)
        n12, n16 = nonces(i, i == len(lay) - 1)
        inner = st.ae2_seal(ex, n16, adg, frame, ch.rounds) if ex else frame
        out.append(AESGCM(es).encrypt(n12, inner, adg))
    return b"".join(out)


def decrypt(master_for, blob, ad=()):
    h16, salt, commit = blob[:16], blob[16:48], blob[48:80]
    if h16[:5] != MAGIC + b"\x01":
        raise ValueError("bukan XUE3")
    level, log2c, flags, t, p, mlog = h16[5:11]
    master = master_for(salt, t, p, mlog)
    k, kx, c2 = keys(master, h16, salt, flags & F_XUE)
    if c2 != commit:
        raise ValueError("kunci salah")
    adg = ad_digest(blob[:80], list(ad))
    ch = Chain(k, kx, level)
    C = 1 << log2c
    ovh = 16 + (32 if flags & F_XUE else 0)
    rest, i, out, short = blob[80:], 0, [], False
    while True:
        last = len(rest) <= C + ovh
        ct, rest = rest[:C + ovh], rest[C + ovh:]
        es, ex = ch.chunk(i)
        n12, n16 = nonces(i, last)
        inner = AESGCM(es).decrypt(n12, ct, adg)
        frame = st.ae2_open(ex, n16, adg, inner, ch.rounds) if ex else inner
        dl = int.from_bytes(frame[:4], "little")
        if 4 + dl > len(frame) or any(frame[4 + dl:]) or (short and dl):
            raise ValueError("bingkai tidak kanonik")
        short = short or dl < C - 4
        out.append(frame[4:4 + dl])
        i += 1
        if last:
            return b"".join(out)


# ---------------------------------------------------------------- XRC3 (kunci publik)

def rc3_kek(ss_m, ss_x, ep, pkx):
    """Penggabung gaya X-Wing: SHA3-256(ss_mlkem || ss_x25519 || publik efemeral || publik X25519 penerima || label)."""
    return hashlib.sha3_256(ss_m + ss_x + ep + pkx + b"XRC3/kek").digest()


def rc3_wrap(kek, filekey):
    return AESGCM(kek).encrypt(bytes(12), filekey, b"XRC3/wrap")


def rc3_header(stanzas):
    return RMAGIC + bytes([1, len(stanzas), 0, 0]) + b"".join(stanzas)


def selftest():
    import random
    R = random.Random(9)
    rnd = lambda n: bytes(R.getrandbits(8) for _ in range(n))
    m, salt = rnd(32), rnd(32)
    for lv in (1, 3, 5, 6):
        for flags in (0, F_PAD, F_XUE, F_PAD | F_XUE):
            for L in (0, 1, 1000, (1 << 10) - 4, 5000):
                d = rnd(L)
                c = encrypt(m, d, lv, 10, flags, salt, [b"a", b"b"])
                assert decrypt(lambda *a: m, c, [b"a", b"b"]) == d
                bad = bytearray(c); bad[-1] ^= 1
                try:
                    decrypt(lambda *a: m, bytes(bad), [b"a", b"b"]); raise AssertionError
                except AssertionError:
                    raise
                except Exception:  # noqa: BLE001
                    pass
    pw = b"kata sandi"
    c = encrypt(argon2id(pw, salt, 1, 5, 1), b"halo", 3, 10, F_PW, salt, (), (1, 1, 5))
    assert decrypt(lambda s, t, p, ml: argon2id(pw, s, t, ml, p), c) == b"halo"
    return True


if __name__ == "__main__":
    print("xueue_std selftest:", selftest())
