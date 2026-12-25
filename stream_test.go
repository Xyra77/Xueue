package xueue

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func keyS() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func saltS() io.Reader {
	s := make([]byte, 24)
	for i := range s {
		s[i] = byte(i)
	}
	return bytes.NewReader(s)
}

func encS(t testing.TB, pt []byte, o StreamOptions, writeSize int) []byte {
	var out bytes.Buffer
	w, err := NewStreamWriter(&out, keyS(), &o)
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

func decS(ct []byte, o StreamOptions) ([]byte, error) {
	r, err := NewStreamReader(bytes.NewReader(ct), keyS(), &o)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestStreamKAT(t *testing.T) {
	for _, v := range streamKATs {
		pt := katBytes(v.size, 47)
		for _, workers := range []int{1, 2, 3, 7} {
			for _, ws := range []int{1 << 20, 333} {
				ct := encS(t, pt, StreamOptions{Level: v.level, AD: streamParts, Log2Chunk: 10, Workers: workers, Rand: saltS()}, ws)
				h, _ := Sum(ct, 32)
				if len(ct) != v.ctLen || hex.EncodeToString(h) != v.ctHash {
					t.Fatalf("level %d ukuran %d worker %d: tidak cocok referensi Python", v.level, v.size, workers)
				}
				got, err := decS(ct, StreamOptions{AD: streamParts, Workers: workers})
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

func TestStreamAttacks(t *testing.T) {
	pt := katBytes(10*1024+77, 5)
	o := StreamOptions{Level: 2, AD: [][]byte{[]byte("a"), []byte("b")}, Log2Chunk: 10, Workers: 3}
	ct := encS(t, pt, o, 4096)
	full := 1024 + TagSize
	H := StreamHeaderSize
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
			if _, err := decS(x, oo); err == nil {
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
		if _, err := decS(ct, oo); !errors.Is(err, ErrStreamAuth) {
			t.Errorf("%s: harus ErrStreamAuth, dapat %v", name, err)
		}
	}
	// key salah dan header diubah: ditolak oleh commitment sebelum data diproses
	wk := bytes.Clone(keyS())
	wk[0] ^= 1
	if _, err := NewStreamReader(bytes.NewReader(ct), wk, &o); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("key salah: %v", err)
	}
	for _, i := range []int{5, 6, 9, 31, 40} {
		x := bytes.Clone(ct)
		x[i] ^= 1
		if _, err := decS(x, o); err == nil {
			t.Errorf("header byte %d diubah: diterima", i)
		}
	}
	// level: penurunan level di header ketahuan (commitment), dan MinLevel menolak file level rendah
	x := bytes.Clone(ct)
	x[5] = 1
	if _, err := decS(x, o); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("level diturunkan: %v", err)
	}
	oo := o
	oo.MinLevel = 3
	if _, err := decS(ct, oo); !errors.Is(err, ErrLevelTooLow) {
		t.Fatalf("MinLevel: %v", err)
	}
	// prefiks yang lolos boleh keluar sebelum galat, tapi tidak boleh ada byte palsu
	bad := bytes.Clone(ct)
	bad[H+7*full+3] ^= 1
	got, err := decS(bad, StreamOptions{AD: o.AD, Workers: 2})
	if !errors.Is(err, ErrStreamAuth) || !bytes.Equal(got, pt[:len(got)]) || len(got) > 7*1024 {
		t.Fatalf("pelepasan prefiks salah: %d byte, %v", len(got), err)
	}
}

func TestStreamRandomSalt(t *testing.T) {
	a := encS(t, []byte("sama"), StreamOptions{}, 100)
	b := encS(t, []byte("sama"), StreamOptions{}, 100)
	if bytes.Equal(a[8:32], b[8:32]) || bytes.Equal(a, b) {
		t.Fatal("salt tidak acak")
	}
	if a[5] != DefaultLevel || a[6] != defaultLog2Chunk {
		t.Fatal("default level/potongan salah")
	}
}

func TestRatchetPivotsAndWipes(t *testing.T) {
	k := keyRatchet{fam: famXUE1, interval: 2, rounds: 24, chain: newLockedKey(keyS())}
	first := bytes.Clone(k.chain.b)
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
	if bytes.Equal(k.chain.b, first) {
		t.Fatal("kunci rantai tidak berpindah")
	}
	slot := k.chain.b[:32:32]
	k.wipe()
	if !bytes.Equal(slot, make([]byte, 32)) || a2.k != ([4]uint64{}) || k.chain.b != nil {
		t.Fatal("wipe tidak menghapus kunci")
	}
}

func TestLockedArena(t *testing.T) {
	avail, locked := LockedMemoryStatus()
	t.Logf("arena tersedia %v, terkunci di RAM %v", avail, locked)
	src := bytes.Repeat([]byte{0xAB}, 32)
	k := newLockedKey(src)
	if !bytes.Equal(src, make([]byte, 32)) {
		t.Fatal("sumber tidak dihapus setelah disalin ke arena")
	}
	if !bytes.Equal(k.b, bytes.Repeat([]byte{0xAB}, 32)) || cap(k.b) != 32 {
		t.Fatal("isi/kapasitas slot salah (kapasitas harus dibatasi agar append tidak menimpa slot tetangga)")
	}
	view := k.b
	k.free()
	k.free() // aman dua kali
	if !bytes.Equal(view, make([]byte, 32)) {
		t.Fatal("slot tidak dinolkan saat dibebaskan")
	}
	// banyak kunci: slot habis => jatuh ke heap tanpa galat
	var ks []*lockedKey
	for i := 0; i < lockedSlots+10; i++ {
		ks = append(ks, newLockedKey(make([]byte, 32)))
	}
	for _, x := range ks {
		x.free()
	}
}

// Masukan sembarang tidak boleh membuat pembaca panic, dan hanya ciphertext sah yang boleh diterima.
func FuzzDecryptStream(f *testing.F) {
	f.Add(encS(f, []byte("halo"), StreamOptions{Log2Chunk: 10, Rand: saltS()}, 10))
	f.Add(encS(f, katBytes(3000, 1), StreamOptions{Level: 5, Log2Chunk: 10, Rand: saltS()}, 10))
	f.Fuzz(func(t *testing.T, ct []byte) {
		pt, err := decS(ct, StreamOptions{Workers: 2})
		if err != nil {
			return
		}
		re := encS(t, pt, StreamOptions{Level: int(ct[5]), Log2Chunk: int(ct[6]), Rand: bytes.NewReader(ct[8:32])}, 1<<20)
		if !bytes.Equal(re, ct) {
			t.Fatal("ciphertext diterima tapi bukan hasil enkripsi yang sah")
		}
	})
}

func benchStream(b *testing.B, level, workers int) {
	pt := make([]byte, 8<<20)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		w, _ := NewStreamWriter(io.Discard, keyS(), &StreamOptions{Level: level, Workers: workers})
		w.Write(pt)
		w.Close()
	}
}

func BenchmarkStreamL3W1(b *testing.B) { benchStream(b, 3, 1) }
func BenchmarkStreamL3WN(b *testing.B) { benchStream(b, 3, 0) }
func BenchmarkStreamL5WN(b *testing.B) { benchStream(b, 5, 0) }

// Potongan 16 MiB di mesin banyak core tidak boleh membuat buffer raksasa: sebelumnya 1 byte data
// dengan 16 worker mengalokasikan ~512 MiB x 2 di penulis dan pembaca.
func TestStreamBatchMemoryBounded(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewStreamWriter(&buf, keyS(), &StreamOptions{Log2Chunk: 24, Workers: 16})
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("x"))
	w.Close()
	if c := cap(w.buf) + cap(w.out); c > 1<<20 {
		t.Fatalf("penulis mengalokasikan %d byte untuk 1 byte data", c)
	}
	r, err := NewStreamReader(bytes.NewReader(buf.Bytes()), keyS(), &StreamOptions{Workers: 16})
	if err != nil {
		t.Fatal(err)
	}
	if c := cap(r.in); c > maxBatchBytes {
		t.Fatalf("buffer pembaca %d MiB melebihi batas", c>>20)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != "x" {
		t.Fatal("round-trip potongan 16 MiB gagal")
	}
	if b := batchFor(64, 1<<16+TagSize); b != 128 {
		t.Fatalf("potongan default tidak boleh dibatasi: batch %d", b)
	}
}
