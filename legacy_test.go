package xueue

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
)

// Primitif keluarga NOL (prefix "NOL") harus tetap cocok dengan vektor beku dari sebelum ganti nama.
func TestLegacyPrimitivesMatchFrozenVectors(t *testing.T) {
	for i, k := range legacyHashKATs {
		d := newDigestP(pfxNOL, k.size, k.rounds)
		d.Write(katBytes(k.msgLen, 0))
		if hex.EncodeToString(d.Sum(nil)) != k.out {
			t.Fatalf("hash NOL #%d tidak cocok vektor lama", i)
		}
	}
	for i, k := range legacyAeadKATs {
		a := newAEADP(pfxNOL, katKey, k.rounds)
		if hex.EncodeToString(a.Seal(nil, katNonce, katBytes(k.ptLen, 5), katBytes(k.adLen, 11))) != k.out {
			t.Fatalf("AEAD NOL #%d tidak cocok vektor lama", i)
		}
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for i, k := range legacyMacKATs {
		m := newMACP(pfxNOL, key, k.outLen)
		m.Write(katBytes(k.msgLen, 31))
		if hex.EncodeToString(m.Sum(nil)) != k.out {
			t.Fatalf("MAC NOL #%d tidak cocok vektor lama", i)
		}
	}
	nonce := make([]byte, 16)
	for i := range nonce {
		nonce[i] = byte(100 + i)
	}
	for i, k := range legacyAe2KATs {
		a := newAEAD2P(pfxNOL, key, k.rounds)
		if hex.EncodeToString(a.Seal(nil, nonce, katBytes(k.ptLen, 43), katBytes(k.adLen, 41))) != k.ct {
			t.Fatalf("AE2 NOL #%d tidak cocok vektor lama", i)
		}
	}
}

// Stream NOL3 lama: penulis internal keluarga NOL3 harus menghasilkan ciphertext yang sama dengan
// vektor beku, dan NewLegacyReader harus membukanya.
func TestLegacyNOL3Vectors(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for _, v := range legacyNol3KATs {
		if v.size > 70000 {
			continue // vektor besar sudah tercakup oleh jalur kode yang sama di XUE1
		}
		s := make([]byte, 24)
		for i := range s {
			s[i] = byte(i)
		}
		var buf bytes.Buffer
		w, err := newStreamWriterF(famNOL3, &buf, key, &StreamOptions{Level: v.level, AD: legacyNol3Parts, Log2Chunk: 10, Rand: bytes.NewReader(s)})
		if err != nil {
			t.Fatal(err)
		}
		pt := katBytes(v.size, 47)
		w.Write(pt)
		w.Close()
		h := newDigestP(pfxNOL, 32, Rounds)
		h.Write(buf.Bytes())
		if buf.Len() != v.ctLen || hex.EncodeToString(h.Sum(nil)) != v.ctHash {
			t.Fatalf("NOL3 level %d ukuran %d: tidak cocok vektor lama", v.level, v.size)
		}
		r, err := NewLegacyReader(bytes.NewReader(buf.Bytes()), key, &StreamOptions{AD: legacyNol3Parts})
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("NewLegacyReader NOL3 gagal: %v", err)
		}
	}
}

// File asli yang dibuat biner NOL versi terakhir (testdata/legacy) harus tetap terbuka.
func TestLegacyRealFiles(t *testing.T) {
	key, err := os.ReadFile("testdata/legacy/key.bin")
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile("testdata/legacy/plain.txt")
	cases := []struct {
		file string
		ad   [][]byte
		want []byte
	}{
		{"nol1.enc", [][]byte{[]byte("v1")}, []byte("file format lama\n")},
		{"nol2.enc", [][]byte{[]byte("lama")}, plain},
		{"nol3.enc", [][]byte{[]byte("v3"), []byte("nama:elvan")}, plain},
	}
	for _, c := range cases {
		ct, err := os.ReadFile("testdata/legacy/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewLegacyReader(bytes.NewReader(ct), key, &StreamOptions{AD: c.ad})
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Fatalf("%s: isi tidak cocok (%v)", c.file, err)
		}
		// AD salah dan key salah harus ditolak
		r, err = NewLegacyReader(bytes.NewReader(ct), key, &StreamOptions{AD: [][]byte{[]byte("salah")}})
		if err == nil {
			_, err = io.ReadAll(r)
		}
		if err == nil {
			t.Fatalf("%s: AD salah diterima", c.file)
		}
		bad := bytes.Clone(key)
		bad[0] ^= 1
		r, err = NewLegacyReader(bytes.NewReader(ct), bad, &StreamOptions{AD: c.ad})
		if err == nil {
			_, err = io.ReadAll(r)
		}
		if err == nil {
			t.Fatalf("%s: key salah diterima", c.file)
		}
	}
	// file XUE1 tidak boleh terbuka lewat jalur lama, dan sebaliknya
	var buf bytes.Buffer
	w, _ := NewStreamWriter(&buf, key, nil)
	w.Write([]byte("x"))
	w.Close()
	if _, err := NewLegacyReader(bytes.NewReader(buf.Bytes()), key, nil); err == nil {
		t.Fatal("XUE1 terbuka lewat NewLegacyReader")
	}
	ct, _ := os.ReadFile("testdata/legacy/nol3.enc")
	if _, err := NewStreamReader(bytes.NewReader(ct), key, nil); err == nil || errors.Is(err, ErrWrongKey) {
		t.Fatalf("NOL3 harus ditolak NewStreamReader sebagai format lain, dapat %v", err)
	}
}

// -min-level tidak boleh bisa dilewati dengan memberi file format lama.
func TestLegacyMinLevel(t *testing.T) {
	key, _ := os.ReadFile("testdata/legacy/key.bin")
	for file, ad := range map[string][][]byte{"nol1.enc": {[]byte("v1")}, "nol2.enc": {[]byte("lama")}} {
		ct, _ := os.ReadFile("testdata/legacy/" + file)
		if _, err := NewLegacyReader(bytes.NewReader(ct), key, &StreamOptions{AD: ad, MinLevel: 2}); !errors.Is(err, ErrLevelTooLow) {
			t.Fatalf("%s: MinLevel 2 harus menolak format tanpa pivot, dapat %v", file, err)
		}
		if _, err := NewLegacyReader(bytes.NewReader(ct), key, &StreamOptions{AD: ad, MinLevel: 1}); err != nil {
			t.Fatalf("%s: MinLevel default harus menerima: %v", file, err)
		}
	}
	ct, _ := os.ReadFile("testdata/legacy/nol3.enc") // level 5
	ad := [][]byte{[]byte("v3"), []byte("nama:elvan")}
	if _, err := NewLegacyReader(bytes.NewReader(ct), key, &StreamOptions{AD: ad, MinLevel: 5}); err != nil {
		t.Fatalf("NOL3 level 5 dengan MinLevel 5: %v", err)
	}
}

func TestLevelParamsImmutable(t *testing.T) {
	for n := 1; n <= 5; n++ {
		lv, ok := LevelParams(n)
		if !ok || lv.PivotEvery < 1 || lv.Rounds < 24 {
			t.Fatalf("level %d tidak valid: %+v", n, lv)
		}
		lv.PivotEvery = 0 // salinan: tidak boleh mengubah parameter format
	}
	if lv, _ := LevelParams(3); lv.PivotEvery != 64 {
		t.Fatal("parameter level berubah lewat salinan")
	}
	for _, n := range []int{-1, 0, 6, 255} {
		if _, ok := LevelParams(n); ok {
			t.Fatalf("level %d diterima", n)
		}
	}
}
