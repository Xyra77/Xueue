package xueue

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestTreeHashKAT(t *testing.T) {
	for _, v := range thKATs {
		data := katBytes(v.size, 53)
		for _, w := range []int{1, 2, 5} {
			h, _ := NewTreeHashWorkers(v.outLen, w)
			// tulis dalam potongan ganjil, dan panggil Sum di tengah (tidak boleh mengubah state)
			for off := 0; off < len(data); off += 7777 {
				h.Write(data[off:min(off+7777, len(data))])
				h.Sum(nil)
			}
			got := hex.EncodeToString(h.Sum(nil))
			if got != v.out {
				t.Fatalf("XUE-TH size=%d out=%d worker=%d: tidak cocok referensi Python", v.size, v.outLen, w)
			}
			h.Reset()
			h.Write(data)
			if hex.EncodeToString(h.Sum(nil)) != v.out {
				t.Fatal("Reset tidak kembali ke awal")
			}
		}
	}
	a, _ := SumTree(nil, 48)
	b := Sum384(nil)
	if bytes.Equal(a, b[:]) {
		t.Fatal("XUE-TH harus terpisah dari XUE-H")
	}
}

func BenchmarkTreeHashWN(b *testing.B) {
	data := make([]byte, 8<<20)
	h, _ := NewTreeHash(48)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		h.Reset()
		h.Write(data)
		h.Sum(nil)
	}
}

func BenchmarkHash8M(b *testing.B) {
	data := make([]byte, 8<<20)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		Sum384(data)
	}
}

// Data yang tepat habis di batas batch (worker 1 = batch 4 daun) harus sama dengan yang tertunda di buffer.
func TestTreeHashBatchBoundary(t *testing.T) {
	for _, n := range []int{4 * TreeLeafSize, 8 * TreeLeafSize, 4*TreeLeafSize + 1} {
		data := katBytes(n, 9)
		h1, _ := NewTreeHashWorkers(48, 1)
		h1.Write(data)
		h5, _ := NewTreeHashWorkers(48, 5)
		h5.Write(data)
		if !bytes.Equal(h1.Sum(nil), h5.Sum(nil)) {
			t.Fatalf("n=%d: hasil bergantung jumlah worker", n)
		}
	}
}
