package nol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func key3() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func salt3() io.Reader {
	s := make([]byte, 24)
	for i := range s {
		s[i] = byte(i)
	}
	return bytes.NewReader(s)
}

func enc3(t testing.TB, pt []byte, o StreamOptions, writeSize int) []byte {
	var out bytes.Buffer
	w, err := NewStreamWriter3(&out, key3(), &o)
	if err != nil {
		t.Fatal(err)
	}
	for len(pt) > 0 {
		c := min(len(pt), writeSize)
		if _, err := w.Write(pt[:c]); err != nil {
			t.Fatal(err)
		}
		pt = pt[c:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func dec3(ct []byte, o StreamOptions) ([]byte, error) {
	r, err := NewStreamReader3(bytes.NewReader(ct), key3(), &o)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestStream3KAT(t *testing.T) {
	for _, v := range nol3KATs {
		pt := katBytes(v.size, 47)
		for _, workers := range []int{1, 2, 3, 7} {
			for _, ws := range []int{1 << 20, 333} {
				ct := enc3(t, pt, StreamOptions{Level: v.level, AD: nol3Parts, Log2Chunk: 10, Workers: workers, Rand: salt3()}, ws)
				h, _ := Sum(ct, 32)
				if len(ct) != v.ctLen || hex.EncodeToString(h) != v.ctHash {
					t.Fatalf("level %d ukuran %d worker %d: tidak cocok referensi Python", v.level, v.size, workers)
				}
				got, err := dec3(ct, StreamOptions{AD: nol3Parts, Workers: workers})
				if err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("level %d ukuran %d: dekripsi gagal: %v", v.level, v.size, err)
				}
			}
		}
	}
}

func TestJoinADKAT(t *testing.T) {
	for _, v := range joinADKATs {
		var parts [][]byte
		for _, p := range v.parts {
			parts = append(parts, []byte(p))
		}
		if hex.EncodeToString(JoinAD(parts...)) != v.enc {
			t.Fatalf("JoinAD(%q) tidak cocok referensi", v.parts)
		}
	}
}

func TestStream3Attacks(t *testing.T) {
	pt := katBytes(10*1024+77, 5)
	o := StreamOptions{Level: 2, AD: [][]byte{[]byte("a"), []byte("b")}, Log2Chunk: 10, Workers: 3}
	ct := enc3(t, pt, o, 4096)
	full := 1024 + TagSize
	H := Stream3HeaderSize
	c0, c1 := ct[H:H+full], ct[H+full:H+2*full]
	join := func(p ...[]byte) []byte { return bytes.Join(p, nil) }
	cases := map[string][]byte{
		"bit dibalik di tengah":      func() []byte { x := bytes.Clone(ct); x[len(x)/2] ^= 1; return x }(),
		"dipotong di batas potongan": ct[:H+5*full],
		"potongan terakhir dibuang":  ct[:H+10*full],
		"dipotong 1 byte":            ct[:len(ct)-1],
		"potongan 0 dan 1 ditukar":   join(ct[:H], c1, c0, ct[H+2*full:]),
		"potongan 0 diulang":         join(ct[:H], c0, c0, ct[H+2*full:]),
		"tambah potongan":            join(ct, c1),
		"tambah 1 byte":              join(ct, []byte{0}),
		"hanya header":               ct[:H],
	}
	for name, x := range cases {
		for _, w := range []int{1, 4} {
			oo := o
			oo.Workers = w
			if _, err := dec3(x, oo); err == nil {
				t.Errorf("%s (worker %d): diterima", name, w)
			}
		}
	}
	for name, ad := range map[string][][]byte{
		"AD digeser":      {[]byte("ab")},
		"AD ditambah":     {[]byte("a"), []byte("b"), nil},
		"AD urutan beda":  {[]byte("b"), []byte("a")},
		"AD tanpa bagian": nil,
	} {
		oo := o
		oo.AD = ad
		if _, err := dec3(ct, oo); !errors.Is(err, ErrStreamAuth) {
			t.Errorf("%s: harus ErrStreamAuth, dapat %v", name, err)
		}
	}
	// key salah dan header diubah: ditolak oleh commitment sebelum data diproses
	wk := bytes.Clone(key3())
	wk[0] ^= 1
	if _, err := NewStreamReader3(bytes.NewReader(ct), wk, &o); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("key salah: %v", err)
	}
	for _, i := range []int{5, 6, 9, 31, 40} {
		x := bytes.Clone(ct)
		x[i] ^= 1
		if _, err := dec3(x, o); err == nil {
			t.Errorf("header byte %d diubah: diterima", i)
		}
	}
	// level: penurunan level di header ketahuan (commitment), dan MinLevel menolak file level rendah
	x := bytes.Clone(ct)
	x[5] = 1
	if _, err := dec3(x, o); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("level diturunkan: %v", err)
	}
	oo := o
	oo.MinLevel = 3
	if _, err := dec3(ct, oo); !errors.Is(err, ErrLevelTooLow) {
		t.Fatalf("MinLevel: %v", err)
	}
	// prefiks yang lolos boleh keluar sebelum galat, tapi tidak boleh ada byte palsu
	bad := bytes.Clone(ct)
	bad[H+7*full+3] ^= 1
	got, err := dec3(bad, StreamOptions{AD: o.AD, Workers: 2})
	if !errors.Is(err, ErrStreamAuth) || !bytes.Equal(got, pt[:len(got)]) || len(got) > 7*1024 {
		t.Fatalf("pelepasan prefiks salah: %d byte, %v", len(got), err)
	}
}

func TestStream3RandomSalt(t *testing.T) {
	a := enc3(t, []byte("sama"), StreamOptions{}, 100)
	b := enc3(t, []byte("sama"), StreamOptions{}, 100)
	if bytes.Equal(a[8:32], b[8:32]) || bytes.Equal(a, b) {
		t.Fatal("salt tidak acak")
	}
	if a[5] != DefaultLevel || a[6] != defaultLog2Chunk3 {
		t.Fatal("default level/potongan salah")
	}
}

func TestRatchetPivotsAndWipes(t *testing.T) {
	k := keyRatchet{interval: 2, rounds: 24}
	copy(k.chain[:], key3())
	first := k.chain
	a0 := k.forChunk(0)
	if k.forChunk(1) != a0 {
		t.Fatal("dalam satu epoch kunci harus sama")
	}
	a2 := k.forChunk(2)
	if a2 == a0 || a2.k == a0.k {
		t.Fatal("pivot tidak mengganti kunci")
	}
	if a0.k == ([4]uint64{}) {
		t.Fatal("kunci epoch lama tidak boleh dihapus sebelum batch selesai")
	}
	k.retire()
	if a0.k != ([4]uint64{}) {
		t.Fatal("kunci epoch lama tidak dihapus setelah retire")
	}
	if k.chain == first {
		t.Fatal("kunci rantai tidak berpindah")
	}
	k.wipe()
	if k.chain != ([32]byte{}) || a2.k != ([4]uint64{}) {
		t.Fatal("wipe tidak menghapus kunci")
	}
}

// Masukan sembarang tidak boleh membuat pembaca panic, dan hanya ciphertext sah yang boleh diterima.
func FuzzDecryptStream3(f *testing.F) {
	f.Add(enc3(f, []byte("halo"), StreamOptions{Log2Chunk: 10, Rand: salt3()}, 10))
	f.Add(enc3(f, katBytes(3000, 1), StreamOptions{Level: 5, Log2Chunk: 10, Rand: salt3()}, 10))
	f.Fuzz(func(t *testing.T, ct []byte) {
		pt, err := dec3(ct, StreamOptions{Workers: 2})
		if err != nil {
			return
		}
		re := enc3(t, pt, StreamOptions{Level: int(ct[5]), Log2Chunk: int(ct[6]), Rand: bytes.NewReader(ct[8:32])}, 1<<20)
		if !bytes.Equal(re, ct) {
			t.Fatal("ciphertext diterima tapi bukan hasil enkripsi yang sah")
		}
	})
}

func benchStream3(b *testing.B, level, workers int) {
	pt := make([]byte, 8<<20)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		w, _ := NewStreamWriter3(io.Discard, key3(), &StreamOptions{Level: level, Workers: workers})
		w.Write(pt)
		w.Close()
	}
}

func BenchmarkStream3L3W1(b *testing.B) { benchStream3(b, 3, 1) }
func BenchmarkStream3L3WN(b *testing.B) { benchStream3(b, 3, 0) }
func BenchmarkStream3L5WN(b *testing.B) { benchStream3(b, 5, 0) }

func BenchmarkStream2(b *testing.B) {
	pt := make([]byte, 8<<20)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		w, _ := NewStreamWriter(io.Discard, key3(), nil)
		w.Write(pt)
		w.Close()
	}
}
