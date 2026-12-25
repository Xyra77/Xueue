#!/usr/bin/env python3
"""
Bangkitkan perm_gen.go (S-box bitsliced, difusi, konstanta), kat_test.go dan kat3_test.go (vektor uji Xueue)
dari implementasi referensi Python (tools/nol_ref.py). Jalankan dari root proyek:
    python3 tools/gen_go.py
Referensi Python adalah sumber kebenaran; kode Go harus menghasilkan keluaran identik.
"""
import hashlib, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xueue_ref as nol

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def mono_name(m):
    if m == 0:
        return "ones"
    if m & (m - 1) == 0:
        return "x%d" % (m.bit_length() - 1)
    return "m%d" % m


def gen_sub(name, doc, anf):
    need = set()

    def add(m):
        if m == 0 or m & (m - 1) == 0 or m in need:
            return
        need.add(m)
        add(m ^ (m & -m))

    for mons in anf:
        for m in mons:
            add(m)
    L = [f"// {doc}", f"func {name}(x0, x1, x2, x3 uint64) (y0, y1, y2, y3 uint64) {{"]
    for m in sorted(need):
        low = m & -m
        j = low.bit_length() - 1
        L.append(f"\t{mono_name(m)} := {mono_name(m ^ low)} & x{j}")
    for i, mons in enumerate(anf):
        terms = [mono_name(m) for m in mons if m != 0]
        const = any(m == 0 for m in mons)
        parts = (["^uint64(0)"] if const else []) + terms
        L.append(f"\ty{i} = " + (" ^ ".join(parts) if parts else "0"))
    L.append("\treturn")
    L.append("}")
    return "\n".join(L)


def gen_lin():
    L = ["// lin: difusi per lane, x ^= rotr(x,s1) ^ rotr(x,s2) ^ rotr(x,s3) ^ rotr(x,s4) (rotasi 128 bit).",
         "func lin(s *State) {",
         "\tvar hi, lo, th, tl, h, l uint64"]
    for i, sh in enumerate(nol.SHIFTS):
        L.append(f"\t// lane {i}")
        L.append(f"\thi, lo = s[{2 * i + 1}], s[{2 * i}]")
        L.append("\tth, tl = hi, lo")
        for k in sh:
            L.append(f"\th, l = rotr128(hi, lo, {k})")
            L.append("\tth ^= h")
            L.append("\ttl ^= l")
        L.append(f"\ts[{2 * i + 1}], s[{2 * i}] = th, tl")
    L.append("}")
    return "\n".join(L)


def sub_inline(anf, xs, ys, pre, ind):
    """Badan S-box bitsliced sebagai pernyataan sebaris (tanpa pemanggilan fungsi)."""
    need = set()

    def add(m):
        if m == 0 or m & (m - 1) == 0 or m in need:
            return
        need.add(m)
        add(m ^ (m & -m))

    for mons in anf:
        for m in mons:
            add(m)

    def nm(m):
        if m & (m - 1) == 0:
            return xs[m.bit_length() - 1]
        return f"{pre}{m}"

    L = []
    for m in sorted(need):
        low = m & -m
        L.append(f"{ind}{nm(m)} := {nm(m ^ low)} & {xs[low.bit_length() - 1]}")
    for i, mons in enumerate(anf):
        terms = [nm(m) for m in mons if m != 0]
        expr = " ^ ".join(terms) if terms else "0"
        if any(m == 0 for m in mons):
            expr = f"^({expr})"
        L.append(f"{ind}{ys[i]} := {expr}")
    return L


def rot_terms(hi, lo, s):
    """Ekspresi (hi', lo') untuk rotasi kanan 128 bit sejauh konstanta s."""
    if s >= 64:
        hi, lo, s = lo, hi, s - 64
    if s == 0:
        return hi, lo
    return f"({hi}>>{s} | {lo}<<{64 - s})", f"({lo}>>{s} | {hi}<<{64 - s})"


def _sbox_opt_check():
    """Rangkaian S-box ringkas (7 AND, 17 XOR) harus identik dengan ANF untuk semua 16 masukan."""
    for x in range(16):
        x0, x1, x2, x3 = [(x >> k) & 1 for k in range(4)]
        v, u, t = x0 & x2, x0 & x3, x2 & x3
        q, pp = v ^ u ^ t, x0 ^ x1 ^ x2
        w = x0 & t
        got = [1 ^ pp ^ q, pp ^ x3 ^ t ^ (x1 & (x2 ^ v ^ t)), x1 ^ q ^ (x1 & x3) ^ w, (x0 & x1) ^ x2 ^ x3 ^ u ^ w]
        want = []
        for mons in nol._ANF:
            b = 0
            for m in mons:
                b ^= int(all((x >> k) & 1 for k in range(4) if (m >> k) & 1))
            want.append(b)
        if got != want:
            raise SystemExit("rangkaian S-box ringkas TIDAK cocok dengan ANF (S-box berubah?): perbarui sub_inline_opt")


def sub_inline_opt(xs, ys, pre, ind):
    """S-box sebaris dengan rangkaian ringkas berbagi suku: lebih sedikit operasi dan nilai sementara
    (tekanan register lebih rendah) daripada sub_inline yang menurunkan langsung dari ANF."""
    _sbox_opt_check()
    x0, x1, x2, x3 = xs
    b0, b2, b4, b6 = ys
    v, u, t, q, p, w = (pre + n for n in ("v", "u", "t", "q", "p", "w"))
    return [
        f"{ind}{v} := {x0} & {x2}",
        f"{ind}{u} := {x0} & {x3}",
        f"{ind}{t} := {x2} & {x3}",
        f"{ind}{q} := {v} ^ {u} ^ {t}",
        f"{ind}{p} := {x0} ^ {x1} ^ {x2}",
        f"{ind}{b0} := ^({p} ^ {q})",
        f"{ind}{w} := {x0} & {t}",
        f"{ind}{b4} := {x1} ^ {q} ^ ({x1} & {x3}) ^ {w}",
        f"{ind}{b6} := ({x0} & {x1}) ^ {x2} ^ {x3} ^ {u} ^ {w}",
        f"{ind}{b2} := {p} ^ {x3} ^ {t} ^ ({x1} & ({x2} ^ {v} ^ {t}))",
    ]


def gen_permute():
    """permute: seluruh ronde dengan state di variabel lokal, S-box dan difusi sebaris.
    Hasilnya identik dengan Round() berulang (diuji), hanya lebih cepat."""
    L = ["// permute: XUE-P dengan state di register; S-box dan difusi ditulis sebaris (hasil identik dengan Round).",
         "func permute(s *State, rounds int) {",
         "\ta0, a1, a2, a3, a4, a5, a6, a7 := s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]",
         "\tfor _, k := range rc[:rounds] {",
         "\t\ta6 ^= k[0]",
         "\t\ta7 ^= k[1]"]
    L += sub_inline_opt(["a0", "a2", "a4", "a6"], ["b0", "b2", "b4", "b6"], "l", "\t\t")
    L += sub_inline_opt(["a1", "a3", "a5", "a7"], ["b1", "b3", "b5", "b7"], "h", "\t\t")
    for i, sh in enumerate(nol.SHIFTS):
        hi, lo = f"b{2 * i + 1}", f"b{2 * i}"
        hs, ls = [hi], [lo]
        for k in sh:
            h, l = rot_terms(hi, lo, k)
            hs.append(h)
            ls.append(l)
        L.append(f"\t\ta{2 * i} = " + " ^ ".join(ls))
        L.append(f"\t\ta{2 * i + 1} = " + " ^ ".join(hs))
    L += ["\t}",
          "\ts[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7] = a0, a1, a2, a3, a4, a5, a6, a7",
          "}"]
    return "\n".join(L)


def gen_perm_go():
    out = ["// Code generated by tools/gen_go.py from tools/xueue_ref.py; DO NOT EDIT.",
           "", "package xueue", ""]
    out.append("// sboxTable: tabel S-box 4-bit (dipakai uji; kode produksi memakai bentuk bitsliced).")
    out.append("var sboxTable = [16]uint8{" + ", ".join(str(v) for v in nol.SBOX) + "}")
    out.append("")
    out.append("// shifts: rotasi difusi per lane.")
    out.append("var shifts = [4][4]uint{" + ", ".join("{" + ", ".join(str(k) for k in sh) + "}" for sh in nol.SHIFTS) + "}")
    out.append("")
    out.append("// rc[r] = {bawah, atas}: 128 bit pecahan dari akar kuadrat bilangan prima ke-(r+1).")
    out.append("var rc = [MaxRounds][2]uint64{")
    for r in range(64):
        v = nol.RC[r]
        out.append("\t{0x%016x, 0x%016x}," % (v & ((1 << 64) - 1), v >> 64))
    out.append("}")
    out.append("")
    out.append(gen_sub("sub", "sub: S-box pada tiap kolom (bit ke-k dari 4 lane), bentuk ANF bitsliced; x0..x3 = 64 kolom dari tiap lane.", nol._ANF))
    out.append("")
    out.append(gen_sub("subInv", "subInv: kebalikan sub.", nol._ANF_INV))
    out.append("")
    out.append(gen_lin())
    out.append("")
    out.append(gen_permute())
    out.append("")
    return "\n".join(out)


def katbytes(n, salt):
    return bytes((i * 7 + 3 + salt) % 251 for i in range(n))


def lane_bytes(st):
    return b"".join(x.to_bytes(16, "little") for x in st)


def gen_kat_go():
    R = random.Random(20261223)
    L = ["// Code generated by tools/gen_go.py from tools/xueue_ref.py; DO NOT EDIT.", "",
         "package xueue", "",
         "type permKAT struct {", "\trounds  int", "\tin, out string", "}", "",
         "type hashKAT struct {", "\tmsgLen, size, rounds int", "\tout                  string", "}", "",
         "type aeadKAT struct {", "\tadLen, ptLen, rounds int", "\tout                  string", "}", ""]
    inputs = [bytes(64), bytes(range(64)), bytes(R.getrandbits(8) for _ in range(64))]
    L.append("var permKATs = []permKAT{")
    for inp in inputs:
        st = [int.from_bytes(inp[16 * i:16 * i + 16], "little") for i in range(4)]
        for r in (1, 2, 5, 24):
            L.append('\t{%d, "%s", "%s"},' % (r, inp.hex(), lane_bytes(nol.perm(st, r)).hex()))
    L.append("}")
    L.append("")
    L.append("var hashKATs = []hashKAT{")
    for n in (0, 1, 2, 15, 16, 17, 31, 32, 33, 47, 48, 49, 100, 255, 256, 1000):
        L.append('\t{%d, 48, 24, "%s"},' % (n, nol.hash(katbytes(n, 0), 48).hex()))
    for n, size, r in ((0, 32, 24), (3, 16, 5), (100, 64, 12), (33, 1, 24), (17, 255, 24), (0, 48, 1)):
        L.append('\t{%d, %d, %d, "%s"},' % (n, size, r, nol.hash(katbytes(n, 0), size, r).hex()))
    L.append("}")
    L.append("")
    key = bytes(range(32))
    nonce = bytes(range(100, 116))
    L.append("var aeadKATs = []aeadKAT{")
    for pt, ad in ((0, 0), (0, 1), (1, 0), (1, 1), (15, 16), (16, 0), (16, 16), (17, 17), (31, 33), (32, 1), (33, 0), (100, 17), (255, 40)):
        L.append('\t{%d, %d, 24, "%s"},' % (ad, pt, nol.seal(key, nonce, katbytes(ad, 11), katbytes(pt, 5)).hex()))
    for pt, ad, r in ((20, 5, 6), (0, 0, 1), (40, 16, 12)):
        L.append('\t{%d, %d, %d, "%s"},' % (ad, pt, r, nol.seal(key, nonce, katbytes(ad, 11), katbytes(pt, 5), r).hex()))
    L.append("}")
    L.append("")
    return "\n".join(L)


def gen_xofmac_kat():
    key = bytes(range(32))
    L = []
    L.append("type xofKAT struct {\n\tmsgLen, outLen int\n\tout            string\n}\n")
    L.append("var xofKATs = []xofKAT{")
    for m, o in ((0, 1), (0, 64), (3, 32), (15, 16), (16, 17), (17, 100), (200, 33)):
        L.append('\t{%d, %d, "%s"},' % (m, o, nol.xof(katbytes(m, 21), o).hex()))
    L.append("}\n")
    L.append("type macKAT struct {\n\tmsgLen, outLen int\n\tout            string\n}\n")
    L.append("var macKATs = []macKAT{")
    for m, o in ((0, 32), (3, 32), (16, 16), (17, 48), (100, 1), (255, 255)):
        L.append('\t{%d, %d, "%s"},' % (m, o, nol.mac(key, katbytes(m, 31), o).hex()))
    L.append("}")
    return "\n".join(L) + "\n"


def gen_nol3_kat():
    import xueue_stream as nol3
    key = bytes(range(32))
    nonce = bytes(range(100, 116))
    L = ["// Kode ini DIBANGKITKAN oleh tools/gen_go.py dari referensi tools/xueue_stream.py. Jangan diedit manual.", "",
         "package xueue", ""]
    L.append("type ae2KAT struct {\n\tptLen, adLen, rounds int\n\tct                  string\n}\n")
    L.append("var ae2KATs = []ae2KAT{")
    for n in (0, 1, 31, 32, 33, 64, 100):
        for a in (0, 5, 32, 40):
            for r in (24, 32):
                if r == 32 and a not in (0, 40):
                    continue
                ct = nol3.ae2_seal(key, nonce, katbytes(a, 41), katbytes(n, 43), r)
                L.append('\t{%d, %d, %d, "%s"},' % (n, a, r, ct.hex()))
    L.append("}\n")
    L.append("var joinADKATs = []struct {\n\tparts []string\n\tenc   string\n}{")
    for parts in ([], [""], ["a"], ["ab", "c"], ["a", "bc"], ["x" * 200, "", "z"], [str(i) for i in range(12)]):
        L.append('\t{[]string{%s}, "%s"},' % (", ".join('"%s"' % p for p in parts), nol3.join_ad([p.encode() for p in parts]).hex()))
    L.append("}\n")
    parts = [b"v1", b"nama:elvan", b"tujuan:arsip"] + [b"bagian-%d" % i for i in range(9)]  # 12 bagian
    L.append("var streamParts = [][]byte{%s}\n" % ", ".join('[]byte("%s")' % p.decode() for p in parts))
    L.append("type streamKAT struct {\n\tlevel, size int\n\tctLen       int\n\tctHash      string // XUE-H 256 bit atas seluruh ciphertext\n}\n")
    L.append("var streamKATs = []streamKAT{")
    pivot_size = {1: 1030 * 1024, 2: 260 * 1024, 3: 66 * 1024 + 5, 4: 17 * 1024 + 1, 5: 3 * 1024}
    for lv in (1, 2, 3, 4, 5):
        for size in (0, 1, 1024, 3000, 5120, pivot_size[lv]):  # ukuran terakhir melewati >= 1 pivot
            ct = nol3.nol3_encrypt(key, parts, katbytes(size, 47), lv, 10, salt=bytes(range(24)))
            assert nol3.nol3_decrypt(key, parts, ct) == katbytes(size, 47)
            L.append('\t{%d, %d, %d, "%s"},' % (lv, size, len(ct), nol.hash(ct, 32).hex()))
    L.append("}\n")
    L.append("type pwKAT struct {\n\tpassword      string\n\tmlog, passes  int\n\tkey           string\n}\n")
    L.append("var pwKATs = []pwKAT{")
    for pw, ml, ps in ((b"", 8, 1), (b"rahasia", 8, 2), (b"x" * 100, 10, 3), (b"pw", 9, 1)):
        L.append('\t{"%s", %d, %d, "%s"},' % (pw.decode(), ml, ps, nol3.pwkdf(pw, bytes(range(24)), ml, ps).hex()))
    L.append("}\n")
    ssm, ssx, ep, rx, fk = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96)), bytes(range(96, 128)), bytes(range(128, 160))
    kek = nol3.rc_kek(ssm, ssx, ep, rx)
    L.append('var rcKAT = struct{ kek, wrapped string }{"%s", "%s"}\n' % (kek.hex(), nol3.rc_wrap(kek, fk).hex()))
    L.append("type thKAT struct {\n\tsize, outLen int\n\tout          string\n}\n")
    L.append("var thKATs = []thKAT{")
    for size in (0, 1, 16383, 16384, 16385, 50000):
        for o in (48, 32):
            L.append('\t{%d, %d, "%s"},' % (size, o, nol3.th(katbytes(size, 53), o).hex()))
    L.append("}")
    return "\n".join(L) + "\n"


def gen_secure_kat():
    import xueue_secure as sec
    key = bytes(range(32))
    salt = bytes(range(32))
    L = ["// Kode ini DIBANGKITKAN oleh tools/gen_go.py dari referensi tools/xueue_secure.py. Jangan diedit manual.", "",
         "package xueue", ""]
    L.append("var padmeKATs = [][2]uint64{%s}\n" % ", ".join("{%d, %d}" % (n, sec.padme(n)) for n in (0, 1, 2, 9, 100, 1000, 1023, 1025, 65536, 100000, 123456789)))
    L.append("type pwIDKAT struct {\n\tpassword     string\n\tmlog, passes int\n\tkey          string\n}\n")
    L.append("var pwIDKATs = []pwIDKAT{")
    for pw, ml, ps in ((b"", 8, 1), (b"rahasia", 8, 2), (b"x" * 100, 10, 3)):
        L.append('\t{"%s", %d, %d, "%s"},' % (pw.decode(), ml, ps, sec.pwkdf_id(pw, salt, ml, ps).hex()))
    L.append("}\n")
    L.append('var pwMasterKAT = "%s" // password "kata sandi", salt 0..31, mlog 8, passes 1\n' % sec.password_master(b"kata sandi", salt, 8, 1).hex())
    parts = [b"v2", b"nama:elvan", b"rahasia-tingkat-tinggi"]
    L.append("var securePartsKAT = [][]byte{%s}\n" % ", ".join('[]byte("%s")' % p.decode() for p in parts))
    L.append("type secureKAT struct {\n\tlevel, size     int\n\tpad, stealth   bool\n\tctLen          int\n\tctHash         string\n}\n")
    L.append("var secureKATs = []secureKAT{")
    pivot = {1: 1030 * 1020, 2: 260 * 1020, 3: 66 * 1020 + 5, 4: 17 * 1020 + 1, 5: 3 * 1020, 6: 3 * 1020 + 7}
    for lv in range(1, 7):
        for size in (0, 1, 1020, 1021, 3000):
            for pad in (False, True):
                for stealth in (False, True):
                    pt = katbytes(size, 61)
                    ct = sec.encrypt(key, pt, parts, lv, 10, pad, stealth, salt)
                    assert sec.decrypt(key, ct, parts, stealth) == pt
                    L.append('\t{%d, %d, %s, %s, %d, "%s"},' % (lv, size, str(pad).lower(), str(stealth).lower(), len(ct), nol.hash(ct, 32).hex()))
        size = pivot[lv]
        pt = katbytes(size, 61)
        ct = sec.encrypt(key, pt, parts, lv, 10, False, False, salt)
        L.append('\t{%d, %d, false, false, %d, "%s"}, // melewati pivot' % (lv, size, len(ct), nol.hash(ct, 32).hex()))
    L.append("}\n")
    L.append("type securePWKAT struct {\n\tstealth bool\n\tctLen   int\n\tctHash  string\n}\n")
    L.append("var securePWKATs = []securePWKAT{")
    for stealth in (False, True):
        ct = sec.encrypt(b"kata sandi", katbytes(2000, 7), parts, 6, 10, True, stealth, salt, pw_params=(8, 1))
        L.append('\t{%s, %d, "%s"},' % (str(stealth).lower(), len(ct), nol.hash(ct, 32).hex()))
    L.append("}\n")
    ssm, ssx, ep, rx, fk = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96)), bytes(range(96, 128)), bytes(range(128, 160))
    kx, ks = sec.rc2_keks(ssm, ssx, ep, rx)
    L.append('var rc2KAT = struct{ kekX, kekS, wrapped string }{"%s", "%s", "%s"}' % (kx.hex(), ks.hex(), sec.rc2_wrap(kx, ks, fk).hex()))
    return "\n".join(L) + "\n"


def gen_channel_kat():
    import xueue_channel as ch
    h32 = lambda b: nol.hash(b, 32).hex()
    L = ["// Kode ini DIBANGKITKAN oleh tools/gen_go.py dari referensi tools/xueue_channel.py. Jangan diedit manual.", "",
         "package xueue", ""]
    L.append("type chFullKAT struct {\n\tauth                       bool\n\tm1, m2, m3                 string // XUE-H-256 pesan\n"
             "\tc2sX, c2sS, s2cX, s2cS, rsX, rsS string\n}\n")
    L.append("var chFullKATs = []chFullKAT{")
    res = {}
    for auth in (False, True):
        m2h = ch.hdr(ch.T_FULL2, 3, 1 if auth else 0) + katbytes(1120 + (1088 if auth else 0), 75)
        r = ch.full_handshake(katbytes(1224, 71), ch.hdr(ch.T_FULL1, 3, 1 if auth else 0) + katbytes(2304, 72),
                              katbytes(32, 73), katbytes(32, 74), katbytes(1224, 79) if auth else b"", m2h,
                              katbytes(32, 76), katbytes(32, 77), katbytes(16, 78),
                              katbytes(32, 80) if auth else None, katbytes(32, 81) if auth else None)
        res[auth] = r
        L.append('\t{%s, "%s", "%s", "%s", "%s", "%s", "%s", "%s", "%s", "%s"},' % (
            str(auth).lower(), h32(r["m1"]), h32(r["m2"]), h32(r["m3"]), r["c2s"][0].hex(), r["c2s"][1].hex(),
            r["s2c"][0].hex(), r["s2c"][1].hex(), r["rs"][0].hex(), r["rs"][1].hex()))
    L.append("}\n")
    sid = katbytes(16, 82)
    r = ch.resume_handshake(sid, res[False]["rs"], ch.hdr(ch.T_RES1, 3, 0) + sid + katbytes(32, 83), 123456789,
                            ch.hdr(ch.T_RES2, 3, 0) + katbytes(32, 84), katbytes(32, 85), 987654321)
    L.append('var chResumeKAT = struct{ r1, r2, m3, c2sX, s2cS, rsX, rsS string }{"%s", "%s", "%s", "%s", "%s", "%s", "%s"}\n' % (
        h32(r["r1"]), h32(r["r2"]), h32(r["m3"]), r["c2s"][0].hex(), r["s2c"][1].hex(), r["rs"][0].hex(), r["rs"][1].hex()))
    L.append("type chRecKAT struct {\n\tlevel, total int\n\thash         string\n}\n")
    L.append("// 70 record dari kunci c2s handshake tanpa autentikasi klien: tipe 1+(i%5), isi katbytes(i*37%300, 90+i),")
    L.append("// padding pada i%3 == 0. Level 3 dan lebih tinggi melewati pivot.")
    L.append("var chRecKATs = []chRecKAT{")
    for lv in range(1, 7):
        d = ch.Dir(res[False]["c2s"], lv)
        out = b"".join(d.seal(1 + i % 5, katbytes(i * 37 % 300, 90 + i), i % 3 == 0) for i in range(70))
        L.append('\t{%d, %d, "%s"},' % (lv, len(out), h32(out)))
    L.append("}")
    return "\n".join(L) + "\n"


def gen_std_kat():
    import xueue_std as xs
    L = ["// Kode ini DIBANGKITKAN oleh tools/gen_go.py dari tools/xueue_std.py dan argon2-cffi. Jangan diedit manual.", "",
         "package xueue", ""]
    L.append("type argonKAT struct {\n\tpw, salt, t, m, p, n, seed int\n\ttag                         string\n}\n")
    L.append("// Argon2id tanpa secret/ad, dari argon2-cffi (implementasi C resmi). pw = katBytes(pw, seed), salt = katBytes(salt, seed+1).")
    L.append("var argonKATs = []argonKAT{")
    for i, (pw, sl, t, m, p, n) in enumerate([(8, 16, 1, 32, 1, 32), (13, 16, 2, 64, 2, 32), (32, 16, 3, 100, 3, 64),
                                             (5, 8, 1, 64, 4, 80), (20, 32, 2, 256, 1, 16), (0, 16, 1, 24, 3, 128)]):
        seed = 300 + 2 * i
        tag = xs.hash_secret_raw(katbytes(pw, seed), katbytes(sl, seed + 1), t, m, p, n, xs.Type.ID)
        L.append('\t{%d, %d, %d, %d, %d, %d, %d, "%s"},' % (pw, sl, t, m, p, n, seed, tag.hex()))
    L.append("}\n")
    L.append("type stdKAT struct {\n\tlevel, log2c, flags, n int\n\tad                    bool\n\ttotal                 int\n\tsha                   string\n}\n")
    L.append("// XUE3: master = katBytes(32, 201), salt = katBytes(32, 202), data = katBytes(n, 203), AD = [\"a\", \"bc\"] bila ad.")
    L.append("var stdKATs = []stdKAT{")
    m, salt = katbytes(32, 201), katbytes(32, 202)
    for lv, lg, fl, n, ad in [(3, 10, 0, 3000, False), (1, 10, 0, 0, False), (5, 10, xs.F_PAD, 2500, True),
                              (4, 10, xs.F_XUE, 4000, True), (6, 11, xs.F_XUE, 9000, True), (2, 12, xs.F_PAD | xs.F_XUE, 100, False),
                              (3, 10, 0, 1020, False), (3, 10, 0, 2040, True)]:
        blob = xs.encrypt(m, katbytes(n, 203), lv, lg, fl, salt, [b"a", b"bc"] if ad else [])
        L.append('\t{%d, %d, %d, %d, %s, %d, "%s"},' % (lv, lg, fl, n, str(ad).lower(), len(blob), hashlib.sha256(blob).hexdigest()))
    L.append("}\n")
    pw = b"kata sandi uji"
    blob = xs.encrypt(xs.argon2id(pw, salt, 2, 6, 2), katbytes(777, 203), 3, 10, xs.F_PW, salt, [], (2, 2, 6))
    L.append('// XUE3 password "kata sandi uji", Argon2id t=2, 64 KiB, p=2, data = katBytes(777, 203), level 3, log2c 10.')
    L.append('var stdPwKAT = struct {\n\ttotal int\n\tsha   string\n}{%d, "%s"}' % (len(blob), hashlib.sha256(blob).hexdigest()))
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    open(os.path.join(ROOT, "perm_gen.go"), "w").write(gen_perm_go())
    open(os.path.join(ROOT, "kat_test.go"), "w").write(gen_kat_go() + "\n" + gen_xofmac_kat())
    open(os.path.join(ROOT, "kat3_test.go"), "w").write(gen_nol3_kat())
    open(os.path.join(ROOT, "kat_secure_test.go"), "w").write(gen_secure_kat())
    open(os.path.join(ROOT, "kat_channel_test.go"), "w").write(gen_channel_kat())
    open(os.path.join(ROOT, "kat_std_test.go"), "w").write(gen_std_kat())
    print("ditulis: perm_gen.go, kat_test.go, kat3_test.go, kat_secure_test.go, kat_channel_test.go, kat_std_test.go")
