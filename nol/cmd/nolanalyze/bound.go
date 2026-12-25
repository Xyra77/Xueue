package main

// Batas bawah TERBUKTI (dengan relaksasi) untuk jumlah S-box aktif pada jalur diferensial/linear,
// dihitung dengan DP atas bobot lane. Ini BUKAN batas tajam, tapi tiap langkahnya sah:
//
//  1. Satu lane 128 bit: bobot x dan bobot L(x) dihubungkan oleh tabel EKSAK untuk bobot <= K di
//     salah satu sisi (enumerasi lengkap: tiap x berbobot w <= K, dan tiap citra berbobot <= K lewat L^-1).
//     Pasangan di mana kedua sisi > K dibiarkan bebas (relaksasi).
//  2. Satu ronde dengan a kolom aktif: bobot lane <= a, jumlah bobot masuk/keluar ke S-box berada di
//     himpunan Minkowski-a dari pasangan (bobot masuk, bobot keluar) S-box yang mungkin (DDT atau LAT).
//     Kolom antar-lane dianggap boleh berimpit sempurna (relaksasi): a >= bobot lane terbesar.
//  3. Ronde dengan a > dcap dihitung berongkos >= dcap+1 dengan keadaan berikutnya bebas.
//
// Hasil: U_r = batas bawah jumlah S-box aktif untuk SEMUA jalur r ronde (tanpa asumsi apa pun lagi).

import (
	"fmt"
	"math/bits"
	"time"

	"github.com/Xyra77/Xueue/nol"
)

const dcap = 24 // batas kolom aktif / bobot lane pada DP terbatas

type relTab struct {
	k   int
	pre [4][8][129]bool // pre[i][w][w'] : x berbobot w bisa punya citra berbobot w'
	img [4][8][129]bool // img[i][w'][w] : citra berbobot w' bisa punya prapeta berbobot w
}

func enumCombos(w int, tab *[128]v128, visit func(v128)) {
	var rec func(start, left int, acc v128)
	rec = func(start, left int, acc v128) {
		if left == 0 {
			visit(acc)
			return
		}
		for p := start; p <= 128-left; p++ {
			rec(p+1, left-1, acc.xor(tab[p]))
		}
	}
	rec(1, w-1, tab[0]) // rotasi: satu bit boleh dipaksa di posisi 0
}

func linLaneInv(sh [4]uint, x v128, tr bool) v128 {
	for k := uint(0); k < 7; k++ {
		y := x
		for _, s := range sh {
			sk := (s << k) & 127
			if tr {
				sk = (128 - sk) % 128
			}
			y = y.xor(rotr(x, sk))
		}
		x = y
	}
	return x
}

func buildRel(tr bool, k int) (*relTab, int) {
	r := &relTab{k: k}
	sh := nol.Shifts()
	for i := 0; i < 4; i++ {
		var fwd, inv [128]v128
		for p := 0; p < 128; p++ {
			fwd[p] = linLane(sh[i], unit(p), tr)
			inv[p] = linLaneInv(sh[i], unit(p), tr)
		}
		for w := 1; w <= k; w++ {
			w := w
			enumCombos(w, &fwd, func(img v128) { r.pre[i][w][img.wt()] = true })
			enumCombos(w, &inv, func(pre v128) { r.img[i][w][pre.wt()] = true })
		}
	}
	mismatch := 0 // uji kewarasan: dua sisi harus sepakat (sekaligus menguji L^-1)
	for i := 0; i < 4; i++ {
		for a := 1; a <= k; a++ {
			for b := 1; b <= k; b++ {
				if r.pre[i][a][b] != r.img[i][b][a] {
					mismatch++
				}
			}
		}
	}
	return r, mismatch
}

func (r *relTab) ok(i, pre, img int) bool {
	if pre == 0 || img == 0 {
		return pre == 0 && img == 0
	}
	if pre <= r.k {
		return r.pre[i][pre][img]
	}
	if img <= r.k {
		return r.img[i][img][pre]
	}
	return true
}

func sboxPairs(lin bool) (p [5][5]bool) {
	t := nol.SBoxTable()
	par := func(x int) int { return bits.OnesCount(uint(x)) & 1 }
	for u := 1; u < 16; u++ {
		for v := 1; v < 16; v++ {
			c := 0
			for x := 0; x < 16; x++ {
				if lin {
					c += 1 - 2*(par(u&x)^par(v&int(t[x])))
				} else if int(t[x]^t[x^u]) == v {
					c++
				}
			}
			if c != 0 {
				p[bits.OnesCount(uint(u))][bits.OnesCount(uint(v))] = true
			}
		}
	}
	return
}

func buildF(p [5][5]bool) [][][]bool {
	F := make([][][]bool, dcap+1)
	grid := func(n int) [][]bool {
		g := make([][]bool, n)
		for i := range g {
			g[i] = make([]bool, n)
		}
		return g
	}
	F[1] = grid(5)
	for wi := 1; wi <= 4; wi++ {
		for wo := 1; wo <= 4; wo++ {
			F[1][wi][wo] = p[wi][wo]
		}
	}
	for a := 2; a <= dcap; a++ {
		F[a] = grid(4*a + 1)
		for s1 := range F[a-1] {
			for t1, ok := range F[a-1][s1] {
				if !ok {
					continue
				}
				for wi := 1; wi <= 4; wi++ {
					for wo := 1; wo <= 4; wo++ {
						if p[wi][wo] {
							F[a][s1+wi][t1+wo] = true
						}
					}
				}
			}
		}
	}
	return F
}

// buildG: untuk a kolom aktif, himpunan (T=jumlah bobot keluaran, S'=jumlah bobot lane berikutnya, M'=bobot lane berikutnya terbesar).
func buildG(a int, allow [4][dcap + 1][]int) [][]bool {
	ns, nm := 4*dcap+1, dcap+1
	nt := 4*a + 1
	cur := []int{0}
	for lane := 0; lane < 4; lane++ {
		mark := make([]bool, nt*ns*nm)
		var next []int
		for _, code := range cur {
			m := code % nm
			s := (code / nm) % ns
			t := code / (nm * ns)
			for e := 0; e <= a; e++ {
				for _, d := range allow[lane][e] {
					m2 := m
					if d > m2 {
						m2 = d
					}
					c := ((t+e)*ns+(s+d))*nm + m2
					if !mark[c] {
						mark[c] = true
						next = append(next, c)
					}
				}
			}
		}
		cur = next
	}
	G := make([][]bool, nt)
	for _, code := range cur {
		m := code % nm
		s := (code / nm) % ns
		t := code / (nm * ns)
		if G[t] == nil {
			G[t] = make([]bool, ns*nm)
		}
		G[t][s*nm+m] = true
	}
	return G
}

func boundFor(lin bool, k int, rmax int) (U []int, R []int, mismatch int) {
	rel, mm := buildRel(lin, k)
	mismatch = mm
	var allow [4][dcap + 1][]int
	for i := 0; i < 4; i++ {
		for e := 0; e <= dcap; e++ {
			for d := 0; d <= dcap; d++ {
				var okk bool
				if lin { // V = L^T U': bobot V = citra, bobot U' = prapeta
					okk = rel.ok(i, d, e)
				} else {
					okk = rel.ok(i, e, d)
				}
				if okk {
					allow[i][e] = append(allow[i][e], d)
				}
			}
		}
	}
	F := buildF(sboxPairs(lin))
	ns, nm := 4*dcap+1, dcap+1
	fAny := make([][]bool, dcap+1)
	reach := make([][][]bool, dcap+1)
	for a := 1; a <= dcap; a++ {
		G := buildG(a, allow)
		fAny[a] = make([]bool, 4*a+1)
		reach[a] = make([][]bool, 4*a+1)
		for S := 0; S <= 4*a; S++ {
			var r []bool
			for T := 0; T <= 4*a; T++ {
				if !F[a][S][T] {
					continue
				}
				fAny[a][S] = true
				if G[T] == nil {
					continue
				}
				if r == nil {
					r = make([]bool, ns*nm)
				}
				for c, v := range G[T] {
					if v {
						r[c] = true
					}
				}
			}
			reach[a][S] = r
		}
	}
	const inf = int32(1 << 30)
	afinal := func(S, M int) int {
		for a := max(M, 1); a <= dcap && a <= S; a++ {
			if S <= 4*a && fAny[a][S] {
				return a
			}
		}
		return 0
	}
	f := make([]int32, ns*nm)
	for i := range f {
		f[i] = inf
	}
	for M := 1; M <= dcap; M++ {
		for S := M; S <= 4*M; S++ {
			f[S*nm+M] = 0
		}
	}
	R = make([]int, rmax+1)
	for t := 1; t <= rmax; t++ {
		best := inf
		g := make([]int32, ns*nm)
		for i := range g {
			g[i] = inf
		}
		for S := 1; S < ns; S++ {
			for M := 1; M < nm; M++ {
				cost := f[S*nm+M]
				if cost >= inf {
					continue
				}
				if af := afinal(S, M); af > 0 && cost+int32(af) < best {
					best = cost + int32(af)
				}
				for a := max(M, 1); a <= dcap && a <= S && S <= 4*a; a++ {
					r := reach[a][S]
					if r == nil {
						continue
					}
					nc := cost + int32(a)
					for c, v := range r {
						if v && nc < g[c] {
							g[c] = nc
						}
					}
				}
			}
		}
		R[t] = int(best)
		f = g
	}
	U = make([]int, rmax+1)
	for r := 1; r <= rmax; r++ {
		u := R[r]
		for j := 0; j < r; j++ {
			if v := R[j] + dcap + 1 + U[r-1-j]; v < u {
				u = v
			}
		}
		U[r] = u
	}
	return
}

func cmdBound(k, rmax int) {
	if k < 1 || k > 7 {
		fmt.Println("K harus 1..7")
		return
	}
	hdr(fmt.Sprintf("batas bawah TERBUKTI (relaksasi) jumlah S-box aktif, tabel lane eksak sampai bobot %d, hingga %d ronde", k, rmax))
	t0 := time.Now()
	type res struct {
		U, R []int
	}
	var out [2]res
	for i, lin := range []bool{false, true} {
		u, r, mm := boundFor(lin, k, rmax)
		out[i] = res{u, r}
		name := "diferensial"
		if lin {
			name = "linear"
		}
		fmt.Printf("  %s: uji kewarasan tabel lane (L vs L^-1) selisih = %d [%.0f dtk]\n", name, mm, time.Since(t0).Seconds())
	}
	known := [2][4]int{{0, 1, 6, 30}, {0, 1, 6, 25}} // batas atas dari jalur nyata (SAT): bukti harus <= ini
	bug := false
	fmt.Println(" ronde |  diferensial: S-box aktif >= | prob <= | linear: S-box aktif >= | |korelasi| <=")
	for r := 1; r <= rmax; r++ {
		fmt.Printf("  %4d |  %12d                | 2^-%-4d | %12d           | 2^-%d\n", r, out[0].U[r], 2*out[0].U[r], out[1].U[r], out[1].U[r])
		if r <= 3 && (out[0].U[r] > known[0][r] || out[1].U[r] > known[1][r]) {
			bug = true
		}
	}
	if bug {
		fmt.Println("  !!! BUG: batas bawah melebihi jalur nyata yang ditemukan solver SAT (1, 6, 30 diferensial; 1, 6, 25 linear)")
	} else {
		fmt.Println("  kewarasan: batas bawah <= jalur nyata dari SAT untuk 1..3 ronde (1, 6, 30 diferensial; 1, 6, 25 linear)")
	}
	fmt.Println("  (relaksasi: kolom antar-lane dianggap boleh berimpit sempurna, jadi angka sebenarnya lebih tinggi)")
}
