package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Xyra77/Xueue"
)

func TestSpeckOfficialVector(t *testing.T) {
	if !speckSelfTest() {
		t.Fatal("Speck32/64 tidak cocok dengan vektor uji resmi")
	}
}

func TestNeuralGenFormat(t *testing.T) {
	d := t.TempDir()
	for _, c := range []struct {
		target string
		bytes  int
	}{{"speck", 1 + 12}, {"ae2", 1 + 96}, {"perm", 1 + 128}} {
		p := filepath.Join(d, c.target)
		cmdNeuralGen(c.target, 3, 50, 5, 7, p)
		st, err := os.Stat(p)
		if err != nil || st.Size() != int64(50*c.bytes) {
			t.Fatalf("%s: ukuran %v, harus %d", c.target, st.Size(), 50*c.bytes)
		}
		b, _ := os.ReadFile(p)
		ones := 0
		for i := 0; i < len(b); i += c.bytes {
			if b[i] > 1 {
				t.Fatal("label bukan 0/1")
			}
			ones += int(b[i])
		}
		if ones == 0 || ones == 50 {
			t.Fatal("label tidak acak")
		}
	}
}

// Mengupas difusi harus tepat membalik difusi: Round(r) = S-box lalu difusi, jadi InvDiffusion setelah satu ronde
// lalu S-box invers pada semua lane = state sebelum ronde (diuji lewat PermuteInv: P^-1 = difusi^-1 lalu S-box^-1).
func TestPeelMatchesRound(t *testing.T) {
	var a xueue.State
	for i := range a {
		a[i] = uint64(i)*0x9e3779b97f4a7c15 + 1
	}
	b := a
	b.Permute(1)
	c := b
	c.InvDiffusion()
	// lane 0-1 hasil kupas dari keystream harus sama dengan kupas dari state penuh (lane saling bebas)
	full := b.Bytes()
	half := peel(full[:32])
	cc := c.Bytes()
	for i := 0; i < 32; i++ {
		if half[i] != cc[i] {
			t.Fatal("kupas dua lane tidak sama dengan kupas state penuh")
		}
	}
	// dan c harus berbeda dari b (difusi benar-benar dibalik), sedangkan difusi(c) kembali ke b diuji lewat PermuteInv
	d := b
	d.PermuteInv(1)
	if d != a {
		t.Fatal("PermuteInv tidak membalik satu ronde")
	}
}

func TestZThreshold(t *testing.T) {
	// 1 uji, alpha 5% dua sisi => 1.96
	if z := zThreshold(1, 0.05); z < 1.95 || z > 1.97 {
		t.Fatal(z)
	}
	if z := zThreshold(32768, 0.01); z < 5.0 || z > 5.2 {
		t.Fatal(z)
	}
}

// dlscan harus menangkap bias nyata pada ronde rendah dan diam pada ronde penuh.
func TestDLScanDetects(t *testing.T) {
	thr1, thr2 := zThreshold(256, 0.01), zThreshold(256*255/2, 0.01)
	if r := dlOne("ae2inv", 3, 5, 4096, true, 1, thr1, thr2); r.hits1 == 0 {
		t.Fatal("ronde 3 harus tertembus:", r.maxZ1)
	}
	if r := dlOne("ae2inv", 24, 5, 4096, true, 1, thr1, thr2); r.hits1 != 0 || r.hits2 != 0 {
		t.Fatal("ronde 24 tampak bias:", r.maxZ1, r.maxZ2)
	}
}
