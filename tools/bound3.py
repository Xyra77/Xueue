#!/usr/bin/env python3
"""Bukti batas bawah S-box aktif untuk jalur r ronde, dari bawah ke atas.

analyze.py mencari minimum dari atas (turun dari batas besar), jadi untuk 3 ronde ia hanya
menghasilkan batas atas sebelum waktu habis. Skrip ini kebalikannya: ia bertanya ke solver
"adakah jalur dengan <= B S-box aktif?" untuk B = 6, 7, 8, ... Tiap jawaban UNSAT adalah
bukti bahwa SEMUA jalur punya >= B+1 S-box aktif. Begitu solver menjawab SAT, minimum eksak
ketemu (B itu sendiri). Kalau waktu habis, batas terakhir yang terbukti tetap sah.

Model CNF sama persis dengan analyze.py (DDT/LAT S-box eksak, difusi XOR per bit, simetri
rotasi kolom 0 aktif di ronde pertama), ditambah klausa redundan yang SAH dan mempercepat:
  - tiap pasangan ronde berurutan punya >= 6 S-box aktif (batas 2 ronde yang sudah terbukti).

Pakai:  python3 tools/bound3.py diff 3 [detik]      atau     python3 tools/bound3.py lin 3 [detik]
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402
from pysat.card import CardEnc, EncType, ITotalizer  # noqa: E402
from pysat.solvers import Solver  # noqa: E402


def main():
    kind = sys.argv[1]
    r = int(sys.argv[2])
    limit = float(sys.argv[3]) if len(sys.argv) > 3 else 3600
    start_b = int(sys.argv[4]) if len(sys.argv) > 4 else 6
    NC = analyze.NC
    cl, (I, O, A), top = analyze.cnf_model(kind, r)
    alits = [A[t][k] for t in range(r) for k in range(NC)]
    extra = []
    # klausa redundan: >= 6 aktif di tiap dua ronde berurutan (teorema 2 ronde)
    for t in range(r - 1):
        lits = A[t] + A[t + 1]
        enc = CardEnc.atleast(lits=lits, bound=6, top_id=top, encoding=EncType.seqcounter)
        top = max(top, enc.nv)
        extra += enc.clauses
    tot = ITotalizer(lits=alits, ubound=64, top_id=top)
    s = Solver(name="cadical195", bootstrap_with=cl + extra + tot.cnf.clauses)
    t0 = time.time()
    proven = start_b - 1  # batas yang sudah diketahui sebelumnya (2 ronde: 6)
    print(f"{kind} r={r}: {len(cl) + len(extra) + len(tot.cnf.clauses)} klausa, batas waktu {limit:.0f} dtk", flush=True)
    for B in range(start_b - 1, 64):
        left = limit - (time.time() - t0)
        if left <= 0:
            break
        t1 = time.time()
        # solve_limited + interrupt lewat timer
        import threading
        timer = threading.Timer(left, s.interrupt)
        timer.start()
        res = s.solve_limited(assumptions=[-tot.rhs[B]], expect_interrupt=True)
        timer.cancel()
        dt = time.time() - t1
        if res is None:
            print(f"  B={B}: waktu habis setelah {dt:.0f} dtk", flush=True)
            break
        if res is False:
            proven = B + 1
            print(f"  TIDAK ADA jalur <= {B} aktif  => terbukti >= {B + 1}   ({dt:.1f} dtk, total {time.time() - t0:.0f})", flush=True)
            continue
        m = set(x for x in s.get_model() if x > 0)
        c = sum(1 for l in alits if l in m)
        per = [sum(1 for k in range(NC) if A[t][k] in m) for t in range(r)]
        print(f"  ADA jalur dengan {c} aktif (per ronde {per})  => minimum EKSAK = {c}   ({dt:.1f} dtk)", flush=True)
        print(f"HASIL {kind} r={r}: minimum = {c} (terbukti eksak)")
        return
    print(f"HASIL {kind} r={r}: terbukti >= {proven} (minimum eksak belum ketemu dalam batas waktu)")


if __name__ == "__main__":
    main()
