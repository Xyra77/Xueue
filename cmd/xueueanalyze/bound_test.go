package main

import (
	"testing"

	"github.com/Xyra77/Xueue"
)

func TestBranchEnumeration(t *testing.T) {
	sh := xueue.Shifts()
	for i := 0; i < 4; i++ {
		for _, tr := range []bool{false, true} {
			if m := minImage(sh[i], tr, 1); m != 5 {
				t.Fatalf("lane %d tr=%v: bobot citra satu bit harus 5, dapat %d", i, tr, m)
			}
			for w := 2; w <= 4; w++ {
				if m := minImage(sh[i], tr, w); m < 5 {
					t.Fatalf("lane %d tr=%v w=%d: citra berbobot %d < 5", i, tr, w, m)
				}
			}
		}
	}
}

func TestLaneInverseAndTables(t *testing.T) {
	sh := xueue.Shifts()
	for i := 0; i < 4; i++ {
		for _, tr := range []bool{false, true} {
			for p := 0; p < 128; p += 13 {
				x := unit(p).xor(unit((p*7 + 3) % 128))
				if y := linLaneInv(sh[i], linLane(sh[i], x, tr), tr); y != x {
					t.Fatalf("L^-1(L(x)) != x (lane %d tr=%v)", i, tr)
				}
			}
		}
	}
	for _, tr := range []bool{false, true} {
		if _, mm := buildRel(tr, 4); mm != 0 {
			t.Fatalf("tabel lane tidak konsisten (tr=%v): %d selisih", tr, mm)
		}
	}
}

func TestBoundSanity(t *testing.T) {
	for i, lin := range []bool{false, true} {
		U, _, mm := boundFor(lin, 4, 6)
		if mm != 0 {
			t.Fatalf("tabel tidak konsisten (lin=%v)", lin)
		}
		if U[1] != 1 || U[2] != 6 {
			t.Fatalf("lin=%v: batas 1 dan 2 ronde harus 1 dan 6, dapat %v", lin, U[:3])
		}
		for r := 1; r < len(U)-1; r++ {
			if U[r+1] < U[r] {
				t.Fatalf("batas harus tidak turun: %v", U)
			}
		}
		// batas bawah tidak boleh melebihi jalur nyata yang ditemukan solver SAT (3 ronde: 30 diferensial, 25 linear)
		if real := []int{30, 25}[i]; U[3] > real {
			t.Fatalf("lin=%v: batas bawah 3 ronde %d melebihi jalur nyata %d", lin, U[3], real)
		}
	}
}
