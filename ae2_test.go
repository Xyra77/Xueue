package xueue

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func ae2Key() ([]byte, []byte) {
	key, nonce := make([]byte, 32), make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(100 + i)
	}
	return key, nonce
}

func TestAE2KAT(t *testing.T) {
	key, nonce := ae2Key()
	for _, v := range ae2KATs {
		a, err := NewAEAD2Rounds(key, v.rounds)
		if err != nil {
			t.Fatal(err)
		}
		pt, ad := katBytes(v.ptLen, 43), katBytes(v.adLen, 41)
		ct := a.Seal(nil, nonce, pt, ad)
		if hex.EncodeToString(ct) != v.ct {
			t.Fatalf("AE2 pt=%d ad=%d r=%d: tidak cocok referensi Python", v.ptLen, v.adLen, v.rounds)
		}
		got, err := a.Open(nil, nonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("AE2 open gagal pt=%d", v.ptLen)
		}
		// in-place: dst = pt[:0] dan dst = ct[:0]
		buf := append(make([]byte, 0, len(pt)+TagSize), pt...)
		if ip := a.Seal(buf[:0], nonce, buf, ad); !bytes.Equal(ip, ct) {
			t.Fatal("seal in-place beda")
		}
		cb := bytes.Clone(ct)
		if ip, err := a.Open(cb[:0], nonce, cb, ad); err != nil || !bytes.Equal(ip, pt) {
			t.Fatal("open in-place gagal")
		}
		for i := 0; i < len(ct); i += 1 + len(ct)/7 {
			bad := bytes.Clone(ct)
			bad[i] ^= 1
			if _, err := a.Open(nil, nonce, bad, ad); err == nil {
				t.Fatalf("tamper byte %d diterima", i)
			}
		}
	}
}

func FuzzAE2(f *testing.F) {
	f.Add([]byte("pesan"), []byte("ad"), uint8(0))
	key, nonce := ae2Key()
	a, _ := NewAEAD2(key)
	f.Fuzz(func(t *testing.T, pt, ad []byte, flip uint8) {
		ct := a.Seal(nil, nonce, pt, ad)
		got, err := a.Open(nil, nonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatal("round-trip gagal")
		}
		ct[int(flip)%len(ct)] ^= 1 << (flip % 8)
		if _, err := a.Open(nil, nonce, ct, ad); err == nil {
			t.Fatal("tamper diterima")
		}
	})
}

func BenchmarkSeal2_64K(b *testing.B) {
	key, nonce := ae2Key()
	a, _ := NewAEAD2(key)
	pt := make([]byte, 65536)
	out := make([]byte, 0, len(pt)+TagSize)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		a.Seal(out[:0], nonce, pt, nil)
	}
}

func BenchmarkSeal1_64K(b *testing.B) {
	key, nonce := ae2Key()
	a, _ := NewAEAD(key)
	pt := make([]byte, 65536)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		a.Seal(nil, nonce, pt, nil)
	}
}
