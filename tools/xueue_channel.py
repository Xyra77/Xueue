"""Referensi Python untuk XCH1, kanal aman Xueue di atas TCP (sumber kebenaran jadwal kunci dan format record).

Referensi ini hanya memuat bagian deterministik: jadwal kunci handshake (dua rantai terpisah, XUE-MAC dan
HKDF-SHA-512), enkripsi pesan handshake, dan record. Nilai DH X25519 dan rahasia ML-KEM masuk sebagai masukan,
karena enkapsulasi ML-KEM di Go tidak bisa dibuat deterministik. Lihat SPEC.md bagian 15.

Ringkasan
  rantai      ck_s = SHA-512("XCH1/ck"), ck_x = XUE-H("XCH1/ck", 32)
  mix(x)      ck_s = HKDF-Extract(salt = ck_s, x);  ck_x = XUE-MAC(ck_x, "XCH1/mix" || x)
  derive(l)   ks = HKDF-Expand(ck_s, "XCH1/" l || SHA-512(T), 32);  kx = XUE-MAC(ck_x, "XCH1/" l || XUE-H(T, 32))
  hseal(k,p)  AES-256-GCM(ks, 0^12, SHA-512(T), XUE-AE2(kx, 0^16, XUE-H(T,32), p))
  record      AES-256-GCM(es, n12, hdr, XUE-AE2_R(ex, n16, hdr, tipe || u16 panjang || isi || nol))
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xueue_ref as nol  # noqa: E402
import xueue_stream as st  # noqa: E402
import xueue_secure as sec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

MAGIC = b"XCH1"
T_FULL1, T_FULL2, T_RES1, T_RES2, T_FIN = 1, 2, 3, 4, 5
R_DATA, R_ACK, R_FIN, R_PING, R_BYE = 1, 2, 3, 4, 5
FLAG_CLIENT_AUTH = 1
LEVELS = sec.LEVELS2          # level 1..6: (pivot setiap n record, ronde XUE-AE2)
MAX_BODY = 16384


def hdr(typ, level=0, flags=0):
    return MAGIC + bytes([1, typ, level, flags])


class HS:
    def __init__(self, prologue):
        self.cks = hashlib.sha512(b"XCH1/ck").digest()
        self.ckx = nol.hash(b"XCH1/ck", 32)
        self.t = bytes(prologue)

    def absorb(self, b):
        self.t += bytes(b)

    def mix_pair(self, x_for_x, x_for_s):
        self.ckx = sec._xmac(self.ckx, b"XCH1/mix", x_for_x)
        self.cks = sec.hkdf_extract(self.cks, x_for_s)

    def mix(self, x):
        self.mix_pair(x, x)

    def derive(self, label):
        ths = hashlib.sha512(self.t).digest()
        thx = nol.hash(self.t, 32)
        lab = b"XCH1/" + label
        return sec._xmac(self.ckx, lab, thx), sec.hkdf_expand(self.cks, lab + ths, 32), ths, thx

    def seal(self, label, pt):
        kx, ks, ths, thx = self.derive(label)
        c = AESGCM(ks).encrypt(bytes(12), st.ae2_seal(kx, bytes(16), thx, pt), ths)
        self.absorb(c)
        return c

    def open(self, label, c):
        kx, ks, ths, thx = self.derive(label)
        pt = st.ae2_open(kx, bytes(16), thx, AESGCM(ks).decrypt(bytes(12), c, ths))
        self.absorb(c)
        return pt

    def finish(self):
        """(c2s, s2c, rs, m3): tiga pasang kunci (kx, ks) dan pesan konfirmasi klien. T tidak berubah."""
        c2s = self.derive(b"c2s")[:2]
        s2c = self.derive(b"s2c")[:2]
        rs = self.derive(b"res")[:2]
        kx, ks, ths, thx = self.derive(b"m3")
        m3 = hdr(T_FIN) + AESGCM(ks).encrypt(bytes(12), st.ae2_seal(kx, bytes(16), thx, b""), ths)
        return c2s, s2c, rs, m3


def full_handshake(server_pub, m1h, ss1, dh1, payload1, m2h, dh2, ss2, payload2, dh3=None, ss3=None):
    """Handshake penuh dari sisi mana pun (nilainya sama). Mengembalikan pesan dan kunci."""
    h = HS(b"XCH1/full" + server_pub)
    h.absorb(m1h)
    h.mix(ss1)
    h.mix(dh1)
    c1 = h.seal(b"m1", payload1)
    h.absorb(m2h)
    h.mix(dh2)
    h.mix(ss2)
    if dh3 is not None:
        h.mix(dh3)
        h.mix(ss3)
    c2 = h.seal(b"m2", payload2)
    c2s, s2c, rs, m3 = h.finish()
    return dict(m1=m1h + c1, m2=m2h + c2, m3=m3, c2s=c2s, s2c=s2c, rs=rs)


def resume_handshake(sid, rs, r1h, client_recv, r2h, dh, server_recv):
    h = HS(b"XCH1/resume" + sid)
    h.mix_pair(rs[0], rs[1])
    h.absorb(r1h)
    c1 = h.seal(b"r1", client_recv.to_bytes(8, "big"))
    h.absorb(r2h)
    h.mix(dh)
    c2 = h.seal(b"r2", server_recv.to_bytes(8, "big"))
    c2s, s2c, rs2, m3 = h.finish()
    return dict(r1=r1h + c1, r2=r2h + c2, m3=m3, c2s=c2s, s2c=s2c, rs=rs2)


class Dir:
    """Satu arah record: kunci rantai (kx, ks), pivot setiap `interval` record."""

    def __init__(self, keys, level):
        self.kx, self.ks = keys
        self.interval, self.rounds = LEVELS[level]
        self.seq = 0

    def _enc(self):
        if self.seq % self.interval == 0:
            if self.seq > 0:
                self.kx = sec._xmac(self.kx, b"XCH1/pivot")
                self.ks = sec.hkdf_expand(self.ks, b"XCH1/pivot", 32)
            self.ex = sec._xmac(self.kx, b"XCH1/enc")
            self.es = sec.hkdf_expand(self.ks, b"XCH1/enc", 32)
        n16 = self.seq.to_bytes(8, "big") + bytes(8)
        n12 = self.seq.to_bytes(8, "big") + bytes(4)
        self.seq += 1
        return n16, n12

    def seal(self, typ, body, pad=False):
        if len(body) > MAX_BODY:
            raise ValueError("isi terlalu besar")
        inner = bytes([typ]) + len(body).to_bytes(2, "big") + bytes(body)
        if pad:
            inner += bytes(sec.padme(max(len(inner), 64)) - len(inner))
        h = (len(inner) + 48).to_bytes(2, "big")
        n16, n12 = self._enc()
        return h + AESGCM(self.es).encrypt(n12, st.ae2_seal(self.ex, n16, h, inner, self.rounds), h)

    def open(self, rec):
        h, c = rec[:2], rec[2:]
        if int.from_bytes(h, "big") != len(c):
            raise ValueError("panjang record")
        n16, n12 = self._enc()
        inner = st.ae2_open(self.ex, n16, h, AESGCM(self.es).decrypt(n12, c, h), self.rounds)
        n = int.from_bytes(inner[1:3], "big")
        if 3 + n > len(inner) or any(inner[3 + n:]):
            raise ValueError("padding record tidak kanonik")
        return inner[0], inner[3:3 + n]


def selftest():
    import random
    R = random.Random(5)
    rnd = lambda n: bytes(R.getrandbits(8) for _ in range(n))
    sp = rnd(1224)
    m1h = hdr(T_FULL1, 3, 0) + rnd(32 + 1088 + 1184)
    m2h = hdr(T_FULL2, 3, 0) + rnd(32 + 1088)
    a = full_handshake(sp, m1h, rnd(32), rnd(32), b"", m2h, rnd(32), rnd(32), rnd(16))
    assert a["c2s"] != a["s2c"] != a["rs"]
    # jalankan ulang dari "sisi server": open harus menghasilkan payload yang sama
    R2 = random.Random(5)
    rnd2 = lambda n: bytes(R2.getrandbits(8) for _ in range(n))
    sp2 = rnd2(1224); m1h2 = hdr(T_FULL1, 3, 0) + rnd2(2304); m2h2 = hdr(T_FULL2, 3, 0) + rnd2(1120)
    ss1, dh1 = rnd2(32), rnd2(32)
    h = HS(b"XCH1/full" + sp2); h.absorb(m1h2); h.mix(ss1); h.mix(dh1)
    assert h.open(b"m1", a["m1"][len(m1h2):]) == b""
    r = resume_handshake(rnd(16), a["rs"], hdr(T_RES1, 3, 0) + rnd(48), 123, hdr(T_RES2, 3, 0) + rnd(32), rnd(32), 456)
    assert r["rs"] != a["rs"]
    for lv in LEVELS:
        tx, rx = Dir(a["c2s"], lv), Dir(a["c2s"], lv)
        for i in range(40):
            body = rnd(R.randrange(0, 300))
            rec = tx.seal(R_DATA, body, pad=(i % 2 == 0))
            assert rx.open(rec) == (R_DATA, body)
        bad = bytearray(tx.seal(R_DATA, b"x")); bad[5] ^= 1
        try:
            rx.open(bytes(bad)); raise AssertionError("tamper lolos")
        except Exception as e:  # noqa: BLE001
            assert "tamper" not in str(e)
    return True


if __name__ == "__main__":
    print("xueue_channel selftest:", selftest())
