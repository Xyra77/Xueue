#!/usr/bin/env python3
"""Referensi Python untuk lapisan keamanan tinggi Xueue (sumber kebenaran untuk kode Go):

  XUE2      format file: kaskade XUE-AE2 (dalam) + AES-256-GCM (luar) per potongan, dengan dua rantai kunci yang
            terpisah total (XUE-MAC untuk Xueue, HKDF-SHA-512 untuk AES). Framing per potongan, padding Padme
            opsional, mode siluman (setiap byte file terlihat acak), level 1..6, dua key commitment.
  XUE-PWKDF-id  KDF password gaya Argon2id: separuh pertama putaran pertama memakai indeks yang tidak
            bergantung password, sisanya bergantung data (menutup trade-off waktu-memori gaya Argon2i).
            Password XUE2 = HKDF-SHA-512(XUE-PWKDF-id || PBKDF2-HMAC-SHA-512 210000 iterasi).
  XRC2      kunci publik: kunci file dibungkus dua lapis (XUE-AE2 lalu AES-256-GCM) dengan dua kek terpisah,
            badan file XUE2.

Butuh paket `cryptography` hanya untuk AES-GCM.
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xueue_ref as nol  # noqa: E402
import xueue_stream as st  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

MAGIC2 = b"XUE2"
LEVELS2 = {1: (1024, 24), 2: (256, 24), 3: (64, 24), 4: (16, 28), 5: (1, 32), 6: (1, 48)}
FLAG_PAD, FLAG_PW = 1, 2
PBKDF2_ITERS = 210000
MIN_PADDED = 512
HC_LEN = 12 + 32 + 64  # H12 || salt || commitX || commitS
CHUNK_OVERHEAD = 32 + 16


# ---------------------------------------------------------------- HKDF-SHA-512 (RFC 5869)

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:n]


def hkdf(ikm, salt, info, n):
    return hkdf_expand(hkdf_extract(salt, ikm), info, n)


# ---------------------------------------------------------------- Padme

def padme(n):
    """Padme (Nikitin dkk. 2019): pembulatan ke atas yang membocorkan O(log log n) bit, overhead <= 12%."""
    if n < 2:
        return n
    e = n.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (n + mask) & ~mask


def frame_layout(L, log2chunk, pad):
    """Daftar (panjang data, panjang terbingkai) per potongan. Terbingkai = 4 (uint32 LE panjang data) + data + nol."""
    C = 1 << log2chunk
    D = C - 4
    lens = [(D, C)] * (L // D) + [(L % D, 4 + L % D)]
    if pad:
        F = sum(f for _, f in lens)
        extra = max(MIN_PADDED, padme(F)) - F
        dl, fl = lens[-1]
        add = min(extra, C - fl)
        lens[-1] = (dl, fl + add)
        extra -= add
        while extra > 0:
            n = max(4, min(extra, C))
            lens.append((0, n))
            extra -= n
    return lens


# ---------------------------------------------------------------- XUE-PWKDF-id

def pwkdf_id(password, salt, mlog, passes, outlen=32):
    if not 8 <= mlog <= 30 or not 1 <= passes <= 16:
        raise ValueError("mlog 8..30, passes 1..16")
    m = 1 << mlog
    u32 = st._u32
    h = nol.xof(b"XUE-PWKDF-id" + u32(mlog) + u32(passes) + u32(len(salt)) + bytes(salt) +
                u32(len(password)) + bytes(password), 128)
    B = [None] * m
    B[0], B[1] = st._blk(h[:64]), st._blk(h[64:])

    def G(x, y):
        r = [a ^ b for a, b in zip(x, y)]
        q = nol.perm(r)
        return [a ^ b for a, b in zip(q, r)]

    idx = nol.xof(b"XUE-PWKDF-id/idx" + bytes(salt), 4 * (m // 2))  # hanya untuk separuh pertama putaran 0
    for p in range(passes):
        for j in range(2 if p == 0 else 0, m):
            prev = B[(j - 1) % m]
            if p == 0 and j < m // 2:
                rj = int.from_bytes(idx[4 * j:4 * j + 4], "little")  # tidak bergantung password
            else:
                rj = prev[0] & 0xFFFFFFFF  # bergantung data (seperti Argon2d)
            ref = rj % j if p == 0 else rj % m
            nb = G(prev, B[ref])
            B[j] = nb if p == 0 else [a ^ b for a, b in zip(nb, B[j])]
    return nol.xof(b"XUE-PWKDF-id/out" + st._blk_bytes(B[m - 1]), outlen)


def password_master(password, salt, mlog, passes):
    """Master dari password: bergantung pada salt dan parameter KDF saja (bukan header lain), supaya mode siluman
    bisa menurunkannya sebelum header dibuka. Header tetap terikat lewat kedua commitment."""
    a = pwkdf_id(password, salt, mlog, passes)
    b = hashlib.pbkdf2_hmac("sha512", password, salt, PBKDF2_ITERS, 32)
    return hkdf(a + b, salt, b"XUE2/pw" + bytes([mlog, passes]), 32)


# ---------------------------------------------------------------- XUE2

def _xmac(key, label, data=b""):
    return nol.mac(key, label + data, 32)


def _h12(level, log2chunk, flags, mlog=0, passes=0):
    return MAGIC2 + bytes([1, level, log2chunk, flags, mlog, passes, 0, 0])


def _keys(master, h12, salt):
    prk = hkdf_extract(salt, master)
    k0x = _xmac(master, b"XUE2/kdf", h12 + salt)
    k0s = hkdf_expand(prk, b"XUE2/aes" + h12, 32)
    commit = _xmac(k0x, b"XUE2/commit") + hkdf_expand(prk, b"XUE2/commit" + h12, 32)
    mask = hkdf_expand(prk, b"XUE2/mask", 12 + 64)
    return k0x, k0s, commit, mask


def _ad(hc, parts):
    j = st.join_ad(parts)
    return nol.hash(hc + j, 32), hashlib.sha512(hc + j).digest()[:32]


def _nonces(i, last):
    n = i.to_bytes(8, "big") + bytes([1 if last else 0])
    return n + bytes(7), n + bytes(3)


def _chunks(k0x, k0s, level, n):
    interval, rounds = LEVELS2[level]
    kx, ks = k0x, k0s
    for i in range(n):
        if i % interval == 0:
            if i > 0:
                kx = _xmac(kx, b"XUE2/pivot")
                ks = hkdf_expand(ks, b"XUE2/pivot", 32)
            ex, es = _xmac(kx, b"XUE2/enc"), hkdf_expand(ks, b"XUE2/enc", 32)
        yield ex, es, rounds


def encrypt(master, pt, parts=(), level=3, log2chunk=16, pad=False, stealth=False, salt=None,
            pw_params=None):
    """master: kunci 32 byte, atau password (bytes) bila pw_params = (mlog, passes)."""
    if level not in LEVELS2 or not 10 <= log2chunk <= 24:
        raise ValueError("level 1..6, log2chunk 10..24")
    salt = os.urandom(32) if salt is None else salt
    if level == 6:
        pad = True  # level 6 (paranoid) selalu memakai padding
    flags = (FLAG_PAD if pad else 0) | (FLAG_PW if pw_params else 0)
    h12 = _h12(level, log2chunk, flags, *(pw_params or (0, 0)))
    if pw_params:
        master = password_master(master, salt, pw_params[0], pw_params[1])
    k0x, k0s, commit, mask = _keys(master, h12, salt)
    hc = h12 + salt + commit
    prefix = salt + bytes(a ^ b for a, b in zip(h12 + commit, mask)) if stealth else hc
    adx, ads = _ad(hc, parts)
    pt = bytes(pt)
    lens = frame_layout(len(pt), log2chunk, pad)
    out, off = bytearray(prefix), 0
    for i, ((dl, fl), (ex, es, rounds)) in enumerate(zip(lens, _chunks(k0x, k0s, level, len(lens)))):
        framed = dl.to_bytes(4, "little") + pt[off:off + dl] + bytes(fl - 4 - dl)
        off += dl
        n16, n12 = _nonces(i, i == len(lens) - 1)
        out += AESGCM(es).encrypt(n12, st.ae2_seal(ex, n16, adx, framed, rounds), ads)
    return bytes(out)


def decrypt(master, ct, parts=(), stealth=False, pw_params=None):
    """Mode password: master = password. Tanpa siluman, parameter KDF dibaca dari header; dengan siluman,
    pemanggil memberi pw_params = (mlog, passes) karena tidak ada yang terlihat di file."""
    ct = bytes(ct)
    if len(ct) < HC_LEN:
        raise ValueError("terlalu pendek")
    if stealth:
        salt = ct[:32]
        if pw_params:
            master = password_master(master, salt, pw_params[0], pw_params[1])
        mask = hkdf_expand(hkdf_extract(salt, master), b"XUE2/mask", 76)
        plain = bytes(a ^ b for a, b in zip(ct[32:108], mask))
        h12, commit = plain[:12], plain[12:]
    else:
        h12, salt, commit = ct[:12], ct[12:44], ct[44:108]
    if h12[:4] != MAGIC2 or h12[4] != 1 or h12[5] not in LEVELS2 or not 10 <= h12[6] <= 24 or h12[10:] != b"\0\0":
        raise ValueError("header tidak dikenali (key salah?)")
    is_pw = bool(h12[7] & FLAG_PW)
    if not stealth and is_pw:
        master = password_master(master, salt, h12[8], h12[9])
    if stealth and pw_params and (h12[8], h12[9]) != tuple(pw_params):
        raise ValueError("parameter password tidak cocok")
    k0x, k0s, c2, _ = _keys(master, h12, salt)
    if not (nol._ct_eq(c2[:32], commit[:32]) and nol._ct_eq(c2[32:], commit[32:])):
        raise ValueError("key salah (commitment)")
    level, log2chunk = h12[5], h12[6]
    hc = h12 + salt + commit
    adx, ads = _ad(hc, parts)
    full = (1 << log2chunk) + CHUNK_OVERHEAD
    body = ct[HC_LEN:]
    pieces = [body[o:o + full] for o in range(0, len(body), full)] or [b""]
    out = bytearray()
    seen_short = False
    for i, (piece, (ex, es, rounds)) in enumerate(zip(pieces, _chunks(k0x, k0s, level, len(pieces)))):
        n16, n12 = _nonces(i, i == len(pieces) - 1)
        framed = st.ae2_open(ex, n16, adx, AESGCM(es).decrypt(n12, piece, ads), rounds)
        dl = int.from_bytes(framed[:4], "little")
        if dl > len(framed) - 4 or any(framed[4 + dl:]) or (seen_short and dl):
            raise ValueError("framing tidak kanonik")
        if dl < len(framed) - 4 or len(framed) < (1 << log2chunk):
            seen_short = True
        out += framed[4:4 + dl]
    return bytes(out)


# ---------------------------------------------------------------- XRC2

def rc2_keks(ss_m, ss_x, ep, rx):
    return nol.hash(b"XRC2/kek" + ss_m + ss_x + ep + rx, 32), hkdf(ss_m + ss_x, ep + rx, b"XRC2/kek", 32)


def rc2_wrap(kek_x, kek_s, file_key):
    return AESGCM(kek_s).encrypt(bytes(12), st.ae2_seal(kek_x, bytes(16), b"XRC2/wrap", file_key), b"XRC2/wrap")


def selftest():
    import random
    R = random.Random(11)
    rnd = lambda n: bytes(R.getrandbits(8) for _ in range(n))
    key = rnd(32)
    assert padme(1000) == 1024 and padme(100000) >= 100000 and padme(100000) <= 112000
    for lv in LEVELS2:
        for size in (0, 1, 1020, 1021, 3000):
            for pad in (False, True):
                for stealth in (False, True):
                    p = rnd(size)
                    c = encrypt(key, p, [b"a", b"b"], lv, 10, pad, stealth)
                    assert decrypt(key, c, [b"a", b"b"], stealth) == p, (lv, size, pad, stealth)
                    if pad:
                        assert len(c) >= MIN_PADDED
    c = encrypt(key, b"x" * 5000, [], 3, 10, False, True)
    try:
        decrypt(rnd(32), c, [], True); raise AssertionError("key salah lolos")
    except ValueError:
        pass
    k = pwkdf_id(b"pw", bytes(32), 8, 2)
    assert k != pwkdf_id(b"pW", bytes(32), 8, 2) and k != st.pwkdf(b"pw", bytes(32), 8, 2)
    c = encrypt(b"kata sandi", b"rahasia", [], 3, 10, True, False, pw_params=(8, 1))
    assert decrypt(b"kata sandi", c, [], False) == b"rahasia"
    c = encrypt(b"kata sandi", b"rahasia", [], 6, 10, True, True, pw_params=(8, 1))
    assert decrypt(b"kata sandi", c, [], True, pw_params=(8, 1)) == b"rahasia"
    for bad in ((b"kata sandI", (8, 1)), (b"kata sandi", (9, 1))):
        try:
            decrypt(bad[0], c, [], True, pw_params=bad[1]); raise AssertionError("password/parameter salah lolos")
        except ValueError:
            pass
    return True


if __name__ == "__main__":
    print("xueue_secure selftest:", selftest())
