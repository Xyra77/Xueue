#!/usr/bin/env python3
"""
analyze.py - harness buat nyerang Xueue sendiri dan ngukur seberapa kuat.

  python3 analyze.py sbox                sifat S-box (DDT/LAT, branch number, derajat)
  python3 analyze.py layer               sifat difusi (invers, difusi penuh, bobot minimum)
  python3 analyze.py engine              cek mesin numpy == implementasi referensi
  python3 analyze.py avalanche           avalanche tiap ronde (z-score 512x512 pasangan bit)
  python3 analyze.py integral            tes kubus / zero-sum tiap ronde
  python3 analyze.py stats               tabrakan hash terpotong, keystream, bias input terstruktur
  python3 analyze.py trails KIND R B     jalur diferensial|linear dengan S-box aktif minimum (SAT)
                                         KIND = diff | lin, R = jumlah ronde, B = batas awal
  python3 analyze.py trailcheck          validasi model trail vs implementasi + cek empiris
  python3 analyze.py all                 semuanya (trails 3 ronde dibatasi waktu)

Butuh: numpy (semua), python-sat untuk trails/trailcheck  (pip install python-sat)
"""
import sys
import time
import random
import subprocess

import numpy as np

import xueue_ref as nol

S = nol.SBOX
NC = nol.W
PAR = [bin(i).count("1") & 1 for i in range(16)]
WT = [bin(i).count("1") for i in range(16)]
FULL = np.uint64(0xFFFFFFFFFFFFFFFF)
ZERO = np.uint64(0)
PAT = [0xAAAAAAAAAAAAAAAA, 0xCCCCCCCCCCCCCCCC, 0xF0F0F0F0F0F0F0F0,
       0xFF00FF00FF00FF00, 0xFFFF0000FFFF0000, 0xFFFFFFFF00000000]


def hdr(t):
    print("\n== " + t + " ==", flush=True)


def popcount(a):
    if hasattr(np, "bitwise_count"):
        return np.bitwise_count(a)
    t = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)
    return t[np.ascontiguousarray(a).view(np.uint8)].reshape(a.shape + (8,)).sum(-1)


def rand64(rng, shape):
    return rng.integers(0, np.iinfo(np.uint64).max, size=shape, dtype=np.uint64, endpoint=True)


# ------------------------------------------------------------------ tabel S-box

def ddt(S):
    T = [[0] * 16 for _ in range(16)]
    for x in range(16):
        for d in range(16):
            T[d][S[x] ^ S[x ^ d]] += 1
    return T


def walsh(S):
    return [[sum(1 - 2 * (PAR[a & x] ^ PAR[b & S[x]]) for x in range(16)) for b in range(16)] for a in range(16)]


def comp_degree(S, b):
    f = [PAR[b & S[x]] for x in range(16)]
    deg = 0
    for m in range(16):
        c = 0
        for v in range(16):
            if v & m == v:
                c ^= f[v]
        if c:
            deg = max(deg, WT[m])
    return deg


def cmd_sbox():
    hdr("S-box")
    T, Wt = ddt(S), walsh(S)
    du = max(T[d][e] for d in range(1, 16) for e in range(16))
    lin = max(abs(Wt[a][b]) for a in range(16) for b in range(16) if (a, b) != (0, 0))
    dbn = min(WT[d] + WT[e] for d in range(1, 16) for e in range(16) if T[d][e])
    lbn = min(WT[a] + WT[b] for a in range(1, 16) for b in range(1, 16) if Wt[a][b])
    print("tabel:", S)
    print("permutasi:", sorted(S) == list(range(16)),
          "| titik tetap:", [x for x in range(16) if S[x] == x],
          "| S(x)=~x:", [x for x in range(16) if S[x] == x ^ 15])
    print(f"differential uniformity = {du} (optimal 4) | linearity = {lin} (optimal 8)")
    print(f"branch number diferensial = {dbn} | linear = {lbn}")
    d11 = [(d, e) for d in (1, 2, 4, 8) for e in (1, 2, 4, 8) if T[d][e]]
    l11 = [(a, b, abs(Wt[a][b])) for a in (1, 2, 4, 8) for b in (1, 2, 4, 8) if Wt[a][b]]
    print("transisi diferensial 1-bit -> 1-bit:", d11 or "tidak ada")
    print("aproksimasi linear 1-bit -> 1-bit (a,b,|W|):", l11)
    print("derajat aljabar koordinat output:", [comp_degree(S, 1 << i) for i in range(4)],
          "| 15 komponen:", sorted(comp_degree(S, b) for b in range(1, 16)))
    dep = [sum(any(((S[x] >> i) & 1) != ((S[x ^ (1 << j)] >> i) & 1) for x in range(16)) for j in range(4)) for i in range(4)]
    print("tiap bit output bergantung ke berapa bit input:", dep)
    print("transisi diferensial berprobabilitas maksimum (4/16):",
          sum(1 for d in range(1, 16) for e in range(16) if T[d][e] == 4))


# ------------------------------------------------------------------ difusi

def dep_rounds(shifts, n=NC, maxr=12):
    worst = 0
    for i0 in range(4):
        v = np.zeros((4, n), bool)
        v[i0, 0] = True
        r = 0
        while r < maxr:
            r += 1
            v = np.tile(v.any(0), (4, 1))
            w = v.copy()
            for i, sh in enumerate(shifts):
                for s in sh:
                    w[i] |= np.roll(v[i], -s)
            v = w
            if v.all():
                break
        else:
            r = 99
        worst = max(worst, r)
    return worst


def lane_lin(i, x):
    y = x
    for s in nol.SHIFTS[i]:
        y ^= nol._rotr(x, s)
    return y


def cmd_layer():
    hdr("lapisan difusi")
    allv = [s for sh in nol.SHIFTS for s in sh]
    print("suku per lane:", [len(sh) + 1 for sh in nol.SHIFTS], "(ganjil => selalu bisa dibalik)")
    print("rotasi:", nol.SHIFTS, "| semua rotasi beda antar lane:", len(set(allv)) == len(allv))
    sid = []
    for sh in nol.SHIFTS:
        pts = [0] + list(sh)
        d = [(x - y) % NC for x in pts for y in pts if x != y]
        sid.append(len(set(d)) == len(d) and 64 not in d)
    print("tiap lane himpunan Sidon (semua selisih unik):", sid)
    R = random.Random(3)
    x = [R.getrandbits(NC) for _ in range(4)]
    print("L^-1(L(x)) = x:", nol._lin_inv(nol._lin(x)) == x)
    y = x
    for _ in range(128):
        y = nol._lin(y)
    print("L^128 = identitas:", y == x)
    print("difusi penuh (tiap bit output bergantung ke tiap bit input) setelah", dep_rounds(nol.SHIFTS), "ronde")
    m1 = min(bin(lane_lin(i, 1)).count("1") for i in range(4))
    m2 = min(bin(lane_lin(i, 1 | (1 << d))).count("1") for i in range(4) for d in range(1, NC))
    m3 = min(bin(lane_lin(i, 1 | (1 << d1) | (1 << d2))).count("1")
             for i in range(4) for d1 in range(1, NC) for d2 in range(d1 + 1, NC))
    print(f"bobot minimum L(x) untuk bobot x = 1, 2, 3 : {m1}, {m2}, {m3}  (jumlah bobot x + L(x) >= {min(1 + m1, 2 + m2, 3 + m3)})")
    pr = all((bin(lane_lin(i, v)).count("1") - bin(v).count("1")) % 2 == 0 for i in range(4) for v in [R.getrandbits(NC) for _ in range(50)])
    print("paritas tiap lane tidak berubah oleh L (sifat umum sirkulan bobot ganjil):", pr)


# ------------------------------------------------------------------ mesin numpy (bitsliced lintas instance)
# A[i] berbentuk (128 kolom, W kata uint64); bit ke-b dari kata ke-w = instance ke-(64w+b).

_RCM = {}


def _rcmask(r):
    if r not in _RCM:
        rc = nol.RC[r]
        _RCM[r] = np.array([FULL if (rc >> k) & 1 else ZERO for k in range(NC)], dtype=np.uint64)[:, None]
    return _RCM[r]


def bs_sub(A, anf):
    mono = [None] * 16
    mono[0] = np.full_like(A[0], FULL)
    for m in range(1, 16):
        low = m & -m
        j = low.bit_length() - 1
        rest = m ^ low
        mono[m] = A[j] if not rest else (mono[rest] & A[j])
    out = []
    for mons in anf:
        acc = np.zeros_like(A[0])
        for m in mons:
            acc ^= mono[m]
        out.append(acc)
    return out


def bs_lin(A):
    out = []
    for a, sh in zip(A, nol.SHIFTS):
        y = a.copy()
        for s in sh:
            y ^= np.roll(a, -s, axis=0)
        out.append(y)
    return out


def bs_round(A, r):
    A = list(A)
    A[3] = A[3] ^ _rcmask(r)
    return bs_lin(bs_sub(A, nol._ANF))


def bs_perm(A, rounds):
    for r in range(rounds):
        A = bs_round(A, r)
    return A


def pack(states):
    A = [np.zeros((NC, 1), np.uint64) for _ in range(4)]
    for b, st in enumerate(states):
        for i in range(4):
            for k in range(NC):
                if (st[i] >> k) & 1:
                    A[i][k, 0] |= np.uint64(1) << np.uint64(b)
    return A


def unpack(A, count):
    res = []
    for b in range(count):
        st = []
        for i in range(4):
            x = 0
            col = A[i][:, 0]
            for k in range(NC):
                if (int(col[k]) >> b) & 1:
                    x |= 1 << k
            st.append(x)
        res.append(st)
    return res


def cmd_engine():
    hdr("mesin numpy vs implementasi referensi")
    R = random.Random(5)
    states = [[R.getrandbits(NC) for _ in range(4)] for _ in range(64)]
    A0 = pack(states)
    ok = True
    for rounds in (1, 2, 3, 8, nol.ROUNDS):
        good = unpack(bs_perm(A0, rounds), 64) == [nol.perm(s, rounds) for s in states]
        ok &= good
        print(f"  {rounds:2d} ronde: {'cocok' if good else 'BEDA'}")
    return ok


# ------------------------------------------------------------------ avalanche

def cmd_avalanche(per=256, rounds_list=(1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 24), seed=1):
    hdr("avalanche per ronde (512 bit masukan x 512 bit keluaran, %d sampel tiap pasangan)" % per)
    rng = np.random.default_rng(seed)
    wpg = per // 64
    Wd = 512 * wpg
    base = [rand64(rng, (NC, Wd)) for _ in range(4)]
    flip = [b.copy() for b in base]
    for g in range(512):
        i, j = divmod(g, NC)
        flip[i][j, g * wpg:(g + 1) * wpg] ^= FULL
    A, B = base, flip
    print(" ronde | rata2 flip |  min  |  max  | max|z| | #|z|>5 | tiap bit mempengaruhi tiap bit")
    for r in range(max(rounds_list)):
        A = bs_round(A, r)
        B = bs_round(B, r)
        if r + 1 in rounds_list:
            cnt = np.zeros((512, 512), dtype=np.int64)
            for i in range(4):
                pc = popcount(A[i] ^ B[i]).astype(np.int64)
                cnt[i * NC:(i + 1) * NC, :] = pc.reshape(NC, 512, wpg).sum(-1)
            z = (cnt - per / 2) / np.sqrt(per / 4)
            print(f"  {r + 1:4d} |   {cnt.mean() / per:.4f}   | {cnt.min() / per:.3f} | {cnt.max() / per:.3f} | {np.abs(z).max():5.1f} | {int((np.abs(z) > 5).sum()):6d} | {'ya' if cnt.min() > 0 else 'belum'}")
    print("  (acak ideal: rata2 0.5; max|z| sekitar 4.5; #|z|>5 sekitar 0)")


# ------------------------------------------------------------------ integral / zero-sum

def cube_inputs(positions, rng):
    d = len(positions)
    Wd = max(1, (1 << d) // 64)
    A = []
    for _ in range(4):
        col = np.where(rng.integers(0, 2, size=(NC, 1)) == 1, FULL, ZERO)
        A.append(np.broadcast_to(col, (NC, Wd)).copy())
    widx = np.arange(Wd, dtype=np.uint64)
    for t, (i, j) in enumerate(positions):
        if t < 6:
            A[i][j, :] = np.uint64(PAT[t])
        else:
            A[i][j, :] = np.where(((widx >> np.uint64(t - 6)) & np.uint64(1)) == 1, FULL, ZERO)
    return A


def cube_sums(A, rounds_list):
    res = {}
    for r in range(max(rounds_list)):
        A = bs_round(A, r)
        if r + 1 in rounds_list:
            nz = 0
            for i in range(4):
                red = np.bitwise_xor.reduce(A[i], axis=1)
                nz += int((popcount(red).astype(np.int64) & 1).sum())
            res[r + 1] = nz
    return res


def cmd_integral(d=20, rounds_list=(1, 2, 3, 4, 5, 6, 8)):
    hdr(f"tes kubus (jumlah XOR keluaran atas 2^{d} masukan; 0 = distinguisher, ~256 = acak)")
    rng = np.random.default_rng(11)
    cubes = []
    for t in range(3):
        pos = rng.choice(512, d, replace=False)
        cubes.append((f"acak #{t + 1}", [divmod(int(p), NC) for p in pos]))
    cubes.append(("lane0 kolom 0..%d" % (d - 1), [(0, j) for j in range(d)]))
    cubes.append(("kolom 0..%d x 4 lane" % (d // 4 - 1), [(i, j) for j in range(d // 4) for i in range(4)]))
    print(" kubus".ljust(26) + "".join(f"r={r:<4d}" for r in rounds_list))
    for name, pos in cubes:
        res = cube_sums(cube_inputs(pos, rng), rounds_list)
        print(" " + name.ljust(25) + "".join(f"{res[r]:<6d}" for r in rounds_list), flush=True)
    print("  (bit keluaran dengan jumlah != 0, dari 512)")


# ------------------------------------------------------------------ statistik

def birthday(trials=8, bits=24):
    out = []
    for t in range(trials):
        seen = set()
        base = random.Random(100 + t).getrandbits(64)
        i = 0
        while True:
            h = nol.hash((base + i).to_bytes(8, "little"))[:bits // 8]
            if h in seen:
                out.append(i + 1)
                break
            seen.add(h)
            i += 1
    return out


def keystream_stats(n=2048):
    key = bytes(range(32))
    data = bytearray()
    for i in range(n):
        data += nol.seal(key, i.to_bytes(16, "little"), b"", bytes(64))[:64]
    arr = np.frombuffer(bytes(data), dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    e = len(arr) / 256
    return float(np.unpackbits(arr).mean()), float(((counts - e) ** 2 / e).sum()), len(arr)


def structured_bias(rounds_list=(1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 24), nbits=16):
    Wd = (1 << nbits) // 64
    A = [np.zeros((NC, Wd), np.uint64) for _ in range(4)]
    widx = np.arange(Wd, dtype=np.uint64)
    for t in range(nbits):
        if t < 6:
            A[0][t, :] = np.uint64(PAT[t])
        else:
            A[0][t, :] = np.where(((widx >> np.uint64(t - 6)) & np.uint64(1)) == 1, FULL, ZERO)
    n = 1 << nbits
    print(" ronde | max|z| frekuensi bit-1 | #bit dengan |z|>4.5 (dari 512)")
    for r in range(max(rounds_list)):
        A = bs_round(A, r)
        if r + 1 in rounds_list:
            z = np.concatenate([(popcount(A[i]).astype(np.int64).sum(axis=1) - n / 2) / np.sqrt(n / 4) for i in range(4)])
            print(f"  {r + 1:4d} | {np.abs(z).max():8.1f}             | {int((np.abs(z) > 4.5).sum())}")


def cmd_stats():
    hdr("statistik")
    t = time.time()
    res = birthday()
    print(f"tabrakan hash terpotong 24 bit (8 percobaan): rata2 {np.mean(res):.0f} hash sampai tabrakan pertama, "
          f"harapan acak sekitar 5134 (simpangan rata2 sekitar 950)  [{time.time() - t:.0f} dtk]")
    ones, chi, n = keystream_stats()
    print(f"keystream {n} byte: frekuensi bit-1 = {ones:.5f} (harapan 0.5 +- 0.001), chi-kuadrat byte = {chi:.0f} (harapan 255 +- 23)")
    print("bias keluaran permutasi untuk input terstruktur (counter 16 bit di lane 0, sisanya nol):")
    structured_bias()


# ------------------------------------------------------------------ pencarian trail (SAT)

def _sat():
    try:
        from pysat.solvers import Solver
        from pysat.card import ITotalizer
        return Solver, ITotalizer
    except ImportError:
        print("butuh python-sat:  pip install python-sat")
        sys.exit(1)


def col_val(L, k):
    return sum(((L[i] >> k) & 1) << i for i in range(4))


def set_col(L, k, v):
    for i in range(4):
        if (v >> i) & 1:
            L[i] |= 1 << k


def rotl(x, s):
    return nol._rotr(x, NC - (s % NC))


def lin_T(U):
    out = []
    for u, sh in zip(U, nol.SHIFTS):
        y = u
        for s in sh:
            y ^= rotl(u, s)
        out.append(y)
    return out


def cnf_model(kind, r, n=NC):
    DD = ddt(S) if kind == "diff" else walsh(S)
    forb = [(u, v) for u in range(16) for v in range(16) if DD[u][v] == 0]
    cnt = [0]

    def nv():
        cnt[0] += 1
        return cnt[0]

    I = [[[nv() for _ in range(n)] for _ in range(4)] for _ in range(r)]
    O = [[[nv() for _ in range(n)] for _ in range(4)] for _ in range(r)]
    A = [[nv() for _ in range(n)] for _ in range(r)]
    cl = []
    for t in range(r):
        for k in range(n):
            vs = [I[t][i][k] for i in range(4)] + [O[t][i][k] for i in range(4)]
            for (u, v) in forb:
                pat = [(u >> i) & 1 for i in range(4)] + [(v >> i) & 1 for i in range(4)]
                cl.append([(-vs[j] if pat[j] else vs[j]) for j in range(8)])
            for i in range(4):
                cl.append([-I[t][i][k], A[t][k]])
            cl.append([-A[t][k]] + [I[t][i][k] for i in range(4)])

    def xor_gate(z, a, b):
        cl.extend([[-z, a, b], [-z, -a, -b], [z, -a, b], [z, a, -b]])

    def xor_many(y, src):
        cur = src[0]
        for j in range(1, len(src)):
            z = y if j == len(src) - 1 else nv()
            xor_gate(z, cur, src[j])
            cur = z

    for t in range(r - 1):
        for i, sh in enumerate(nol.SHIFTS):
            for k in range(n):
                if kind == "diff":
                    src = [O[t][i][k]] + [O[t][i][(k + s) % n] for s in sh]
                    y = I[t + 1][i][k]
                else:
                    src = [I[t + 1][i][k]] + [I[t + 1][i][(k - s) % n] for s in sh]
                    y = O[t][i][k]
                xor_many(y, src)
    cl.append([A[0][0]])  # simetri rotasi: kolom 0 aktif di ronde pertama
    return cl, (I, O, A), cnt[0]


def extract(model, I, O, r):
    ms = set(l for l in model if l > 0)
    Ds = [[sum(1 << k for k in range(NC) if I[t][i][k] in ms) for i in range(4)] for t in range(r)]
    Es = [[sum(1 << k for k in range(NC) if O[t][i][k] in ms) for i in range(4)] for t in range(r)]
    return Ds, Es


def min_active(kind, r, bstart, verbose=True):
    Solver, ITotalizer = _sat()
    cl, (I, O, A), top = cnf_model(kind, r)
    alits = [A[t][k] for t in range(r) for k in range(NC)]
    tot = ITotalizer(lits=alits, ubound=bstart + 1, top_id=top)
    s = Solver(name="cadical195", bootstrap_with=cl + tot.cnf.clauses)
    best, trail, B, t0 = None, None, bstart, time.time()
    while True:
        t1 = time.time()
        if s.solve(assumptions=[-tot.rhs[B]]):
            m = s.get_model()
            c = sum(1 for l in alits if l in set(x for x in m if x > 0))
            best, trail = c, extract(m, I, O, r)
            if verbose:
                print(f"  {kind} r={r}: ada jalur dengan {c} S-box aktif ({time.time() - t1:.1f}s)", flush=True)
            B = c - 1
            if B < 0:
                break
        else:
            if verbose:
                print(f"  {kind} r={r}: TIDAK ADA jalur <= {B} S-box aktif ({time.time() - t1:.1f}s)"
                      + (f"  => minimum = {best} (terbukti)" if best is not None else ""), flush=True)
            s.delete()
            return best, trail, True
    s.delete()
    return best, trail, False


def cmd_trails(kind, r, bstart):
    hdr(f"jalur {'diferensial' if kind == 'diff' else 'linear'} {r} ronde, S-box aktif minimum (mulai dari batas {bstart})")
    best, _, proven = min_active(kind, r, bstart)
    print("hasil:", best, "(terbukti minimum)" if proven else "(batas atas; bukti belum selesai)")
    if kind == "diff":
        print(f"  => probabilitas jalur terbaik <= 2^-{2 * best} (tiap S-box aktif paling banyak 2^-2)")
    else:
        print(f"  => |korelasi| jalur terbaik <= 2^-{best} (tiap S-box aktif paling banyak 2^-1)")


def run_limited(args, seconds):
    try:
        out = subprocess.run([sys.executable, __file__] + args, capture_output=True, text=True, timeout=seconds).stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        out += f"  (dihentikan setelah {seconds} dtk; angka terakhir = batas atas, bukti belum selesai)\n"
    print(out, end="")


# ------------------------------------------------------------------ validasi model trail

def rand_trail_diff(r, rng, DD):
    cols = [0] + rng.sample(range(1, NC), rng.choice([0, 1, 2]))
    D = [0] * 4
    for k in cols:
        set_col(D, k, rng.randrange(1, 16))
    Ds, Es = [], []
    for t in range(r):
        E = [0] * 4
        for k in range(NC):
            u = col_val(D, k)
            if u:
                set_col(E, k, rng.choice([v for v in range(16) if DD[u][v]]))
        Ds.append(D)
        Es.append(E)
        if t < r - 1:
            D = nol._lin(E)
    return Ds, Es


def rand_trail_lin(r, rng, Wt):
    cols = [0] + rng.sample(range(1, NC), rng.choice([0, 1, 2]))
    U, V = [None] * r, [None] * r
    last = [0] * 4
    for k in cols:
        set_col(last, k, rng.randrange(1, 16))
    U[r - 1] = last
    for t in range(r - 1, -1, -1):
        if t < r - 1:
            Ut = [0] * 4
            for k in range(NC):
                v = col_val(V[t], k)
                if v:
                    set_col(Ut, k, rng.choice([u for u in range(1, 16) if Wt[u][v]]))
            U[t] = Ut
        Vt = [0] * 4
        if t == r - 1:
            for k in range(NC):
                u = col_val(U[t], k)
                if u:
                    set_col(Vt, k, rng.choice([v for v in range(1, 16) if Wt[u][v]]))
            V[t] = Vt
        if t > 0:
            V[t - 1] = lin_T(U[t])
    # putar supaya kolom aktif pertama ronde 0 jatuh di kolom 0 (model simetris terhadap rotasi)
    k0 = next(k for k in range(NC) if col_val(U[0], k))
    rot = lambda L: [nol._rotr(x, k0) for x in L]
    return [rot(u) for u in U], [rot(v) for v in V]


def assign(I, O, A, Ds, Es):
    lits = []
    for t in range(len(Ds)):
        for i in range(4):
            for k in range(NC):
                lits.append(I[t][i][k] if (Ds[t][i] >> k) & 1 else -I[t][i][k])
                lits.append(O[t][i][k] if (Es[t][i] >> k) & 1 else -O[t][i][k])
        for k in range(NC):
            lits.append(A[t][k] if col_val(Ds[t], k) else -A[t][k])
    return lits


def consistent(kind, Ds, Es):
    DD = ddt(S) if kind == "diff" else walsh(S)
    r = len(Ds)
    for t in range(r):
        for k in range(NC):
            u, v = col_val(Ds[t], k), col_val(Es[t], k)
            if (u == 0) != (v == 0) or DD[u][v] == 0:
                return False
    for t in range(r - 1):
        if kind == "diff" and nol._lin(Es[t]) != Ds[t + 1]:
            return False
        if kind == "lin" and lin_T(Ds[t + 1]) != Es[t]:
            return False
    return True


def empirical_diff(chunks=8, wd=4096):
    DD = ddt(S)
    best = None
    for u in range(1, 16):
        for v in range(1, 16):
            if DD[u][v] == 4 and (best is None or (WT[v], WT[u]) < best[0]):
                best = ((WT[v], WT[u]), u, v)
    _, u, v = best
    D0 = [0] * 4
    set_col(D0, 0, u)
    E0 = [0] * 4
    set_col(E0, 0, v)
    D1 = nol._lin(E0)
    E1 = [0] * 4
    prob = DD[u][v] / 16
    for k in range(NC):
        uu = col_val(D1, k)
        if uu:
            c = max((DD[uu][vv], -WT[vv], vv) for vv in range(1, 16) if DD[uu][vv])
            set_col(E1, k, c[2])
            prob *= c[0] / 16
    D2 = nol._lin(E1)
    rng = np.random.default_rng(99)
    hit = 0
    total = 0
    for _ in range(chunks):
        X = [rand64(rng, (NC, wd)) for _ in range(4)]
        Y = [x.copy() for x in X]
        for i in range(4):
            for k in range(NC):
                if (D0[i] >> k) & 1:
                    Y[i][k, :] ^= FULL
        A, B = bs_perm(X, 2), bs_perm(Y, 2)
        acc = np.full((wd,), FULL, dtype=np.uint64)
        for i in range(4):
            diff = A[i] ^ B[i]
            for k in range(NC):
                exp = FULL if (D2[i] >> k) & 1 else ZERO
                acc &= ~(diff[k] ^ exp)
        hit += int(popcount(acc).astype(np.int64).sum())
        total += wd * 64
    return prob, hit, total


def cmd_trailcheck():
    hdr("validasi model trail terhadap implementasi")
    Solver, _ = _sat()
    rng = random.Random(7)
    for kind in ("diff", "lin"):
        cl, (I, O, A), _top = cnf_model(kind, 3)
        s = Solver(name="cadical195", bootstrap_with=cl)
        DD = ddt(S) if kind == "diff" else walsh(S)
        okc = 0
        for _ in range(25):
            Ds, Es = rand_trail_diff(3, rng, DD) if kind == "diff" else rand_trail_lin(3, rng, DD)
            assert consistent(kind, Ds, Es)
            okc += bool(s.solve(assumptions=assign(I, O, A, Ds, Es)))
        s.delete()
        print(f"  {kind}: {okc}/25 jalur sah acak (3 ronde, dibangun dari implementasi) diterima model SAT")
    for kind in ("diff", "lin"):
        best, trail, proven = min_active(kind, 2, 30, verbose=False)
        print(f"  {kind}: jalur minimum 2 ronde ({best} S-box aktif, terbukti={proven}) konsisten dengan implementasi:",
              consistent(kind, *trail))
    prob, hit, total = empirical_diff()
    print(f"  cek empiris diferensial 2 ronde: prediksi jalur tunggal 2^{np.log2(prob):.1f}; terukur {hit}/{total} = "
          f"2^{np.log2(max(hit, 1) / total):.1f} (harus >= prediksi, karena jalur lain ikut menambah)")


# ------------------------------------------------------------------ main

def cmd_all():
    t0 = time.time()
    cmd_sbox()
    cmd_layer()
    ok = cmd_engine()
    if not ok:
        print("mesin numpy tidak cocok, hentikan.")
        return
    cmd_avalanche()
    cmd_integral()
    cmd_stats()
    for kind in ("diff", "lin"):
        cmd_trails(kind, 2, 30)
    hdr("jalur 3 ronde (dibatasi 45 dtk per jenis; bukti penuh butuh jauh lebih lama)")
    for kind in ("diff", "lin"):
        run_limited(["trails", kind, "3", "60"], 45)
    cmd_trailcheck()
    print(f"\nselesai dalam {time.time() - t0:.0f} dtk")


def main():
    a = sys.argv[1:] or ["all"]
    c = a[0]
    if c == "sbox":
        cmd_sbox()
    elif c == "layer":
        cmd_layer()
    elif c == "engine":
        sys.exit(0 if cmd_engine() else 1)
    elif c == "avalanche":
        cmd_avalanche()
    elif c == "integral":
        cmd_integral()
    elif c == "stats":
        cmd_stats()
    elif c == "trails":
        cmd_trails(a[1], int(a[2]), int(a[3]))
    elif c == "trailcheck":
        cmd_trailcheck()
    elif c == "all":
        cmd_all()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
