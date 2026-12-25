package xueue

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"math/rand"
	"testing"
)

func katBytes(n, salt int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + 3 + salt) % 251)
	}
	return b
}

func randState(r *rand.Rand) (s State) {
	for i := range s {
		s[i] = r.Uint64()
	}
	return
}

func TestSubMatchesTable(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 200; n++ {
		x := [4]uint64{r.Uint64(), r.Uint64(), r.Uint64(), r.Uint64()}
		y0, y1, y2, y3 := sub(x[0], x[1], x[2], x[3])
		for k := 0; k < 64; k++ {
			v := (x[0]>>k)&1 | (x[1]>>k)&1<<1 | (x[2]>>k)&1<<2 | (x[3]>>k)&1<<3
			w := uint64(sboxTable[v])
			got := (y0>>k)&1 | (y1>>k)&1<<1 | (y2>>k)&1<<2 | (y3>>k)&1<<3
			if got != w {
				t.Fatalf("kolom %d: S(%d)=%d, dapat %d", k, v, w, got)
			}
		}
		z0, z1, z2, z3 := subInv(y0, y1, y2, y3)
		if z0 != x[0] || z1 != x[1] || z2 != x[2] || z3 != x[3] {
			t.Fatal("subInv(sub(x)) != x")
		}
	}
}

func TestLinInverse(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for n := 0; n < 100; n++ {
		s := randState(r)
		c := s
		lin(&c)
		if c == s {
			t.Fatal("lin tidak berbuat apa-apa")
		}
		linInv(&c)
		if c != s {
			t.Fatal("linInv(lin(x)) != x")
		}
	}
}

func TestPermuteInverse(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for _, rounds := range []int{0, 1, 2, 5, 24, 64} {
		s := randState(r)
		c := s
		c.Permute(rounds)
		if rounds > 0 && c == s {
			t.Fatalf("Permute(%d) identitas", rounds)
		}
		c.PermuteInv(rounds)
		if c != s {
			t.Fatalf("PermuteInv(Permute(x)) != x untuk %d ronde", rounds)
		}
	}
}

func TestPermKAT(t *testing.T) {
	for i, k := range permKATs {
		in, _ := hex.DecodeString(k.in)
		var s State
		s.SetBytes(in)
		s.Permute(k.rounds)
		b := s.Bytes()
		if hex.EncodeToString(b[:]) != k.out {
			t.Fatalf("KAT permutasi #%d (%d ronde) tidak cocok dengan referensi Python", i, k.rounds)
		}
	}
}

func TestRCDerivation(t *testing.T) {
	var primes []int64
	for c := int64(2); len(primes) < MaxRounds; c++ {
		ok := true
		for _, p := range primes {
			if p*p > c {
				break
			}
			if c%p == 0 {
				ok = false
				break
			}
		}
		if ok {
			primes = append(primes, c)
		}
	}
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	for r, p := range primes {
		v := new(big.Int).Sqrt(new(big.Int).Lsh(big.NewInt(p), 256))
		v.And(v, mask)
		lo := new(big.Int).And(v, new(big.Int).SetUint64(^uint64(0))).Uint64()
		hi := new(big.Int).Rsh(v, 64).Uint64()
		if rc[r][0] != lo || rc[r][1] != hi {
			t.Fatalf("RC[%d] tidak sama dengan pecahan akar kuadrat %d", r, p)
		}
	}
}

func TestHashKAT(t *testing.T) {
	for i, k := range hashKATs {
		h, err := NewHashRounds(k.size, k.rounds)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(katBytes(k.msgLen, 0))
		if got := hex.EncodeToString(h.Sum(nil)); got != k.out {
			t.Fatalf("KAT hash #%d (len=%d size=%d rounds=%d): %s != %s", i, k.msgLen, k.size, k.rounds, got, k.out)
		}
	}
	d := Sum384(katBytes(100, 0))
	want := hashKATs[12].out // msgLen 100, size 48, rounds 24
	if hex.EncodeToString(d[:]) != want {
		t.Fatal("Sum384 tidak cocok")
	}
}

func TestHashStreaming(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	for n := 0; n < 300; n++ {
		msg := make([]byte, r.Intn(200))
		r.Read(msg)
		size := 1 + r.Intn(100)
		want, _ := Sum(msg, size)
		h, _ := NewHash(size)
		rest := msg
		for len(rest) > 0 {
			c := 1 + r.Intn(40)
			if c > len(rest) {
				c = len(rest)
			}
			h.Write(rest[:c])
			rest = rest[c:]
			_ = h.Sum(nil) // Sum tidak boleh mengubah state
		}
		if !bytes.Equal(h.Sum(nil), want) {
			t.Fatalf("streaming != sekali jalan (len=%d size=%d)", len(msg), size)
		}
		h.Reset()
		h.Write(msg)
		if !bytes.Equal(h.Sum([]byte("pre")), append([]byte("pre"), want...)) {
			t.Fatal("Reset/append salah")
		}
	}
	if _, err := NewHash(0); err == nil {
		t.Fatal("size 0 harus ditolak")
	}
	if _, err := NewHash(256); err == nil {
		t.Fatal("size 256 harus ditolak")
	}
}

var (
	katKey = func() []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}()
	katNonce = func() []byte {
		b := make([]byte, 16)
		for i := range b {
			b[i] = byte(100 + i)
		}
		return b
	}()
)

func TestAEADKAT(t *testing.T) {
	for i, k := range aeadKATs {
		a, err := NewAEADRounds(katKey, k.rounds)
		if err != nil {
			t.Fatal(err)
		}
		ad, pt := katBytes(k.adLen, 11), katBytes(k.ptLen, 5)
		ct := a.Seal(nil, katNonce, pt, ad)
		if hex.EncodeToString(ct) != k.out {
			t.Fatalf("KAT AEAD #%d (ad=%d pt=%d rounds=%d) tidak cocok dengan referensi Python", i, k.adLen, k.ptLen, k.rounds)
		}
		got, err := a.Open(nil, katNonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("Open KAT #%d gagal: %v", i, err)
		}
	}
}

func TestAEADRoundTripAndTamper(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	a, _ := NewAEAD(katKey)
	for n := 0; n < 120; n++ {
		pt := make([]byte, n)
		ad := make([]byte, r.Intn(50))
		r.Read(pt)
		r.Read(ad)
		ct := a.Seal(nil, katNonce, pt, ad)
		if len(ct) != n+TagSize {
			t.Fatal("panjang ciphertext salah")
		}
		got, err := a.Open(nil, katNonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("round-trip gagal untuk len=%d", n)
		}
		if n%11 == 0 {
			for i := 0; i < len(ct)*8; i++ {
				c := append([]byte(nil), ct...)
				c[i/8] ^= 1 << (i % 8)
				if out, err := a.Open(nil, katNonce, c, ad); err == nil || out != nil {
					t.Fatalf("bit %d diubah tapi diterima (len=%d)", i, n)
				}
			}
			if _, err := a.Open(nil, katNonce, ct, append(append([]byte(nil), ad...), 0)); err == nil {
				t.Fatal("AD berbeda diterima")
			}
			n2 := append([]byte(nil), katNonce...)
			n2[7] ^= 0x10
			if _, err := a.Open(nil, n2, ct, ad); err == nil {
				t.Fatal("nonce berbeda diterima")
			}
			k2 := append([]byte(nil), katKey...)
			k2[31] ^= 1
			b, _ := NewAEAD(k2)
			if _, err := b.Open(nil, katNonce, ct, ad); err == nil {
				t.Fatal("key berbeda diterima")
			}
		}
	}
	if _, err := a.Open(nil, katNonce, make([]byte, TagSize-1), nil); err == nil {
		t.Fatal("ciphertext terlalu pendek harus ditolak")
	}
	if _, err := NewAEAD(make([]byte, 16)); err == nil {
		t.Fatal("key 16 byte harus ditolak")
	}
}

func TestAEADInPlaceAndAppend(t *testing.T) {
	a, _ := NewAEAD(katKey)
	pt := katBytes(77, 1)
	ad := katBytes(9, 2)
	want := a.Seal(nil, katNonce, pt, ad)

	buf := make([]byte, len(pt), len(pt)+TagSize)
	copy(buf, pt)
	ct := a.Seal(buf[:0], katNonce, buf, ad)
	if !bytes.Equal(ct, want) {
		t.Fatal("Seal in-place beda hasil")
	}
	back, err := a.Open(ct[:0], katNonce, ct, ad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("Open in-place gagal: %v", err)
	}
	pre := []byte("awalan")
	out := a.Seal(pre, katNonce, pt, ad)
	if !bytes.Equal(out[:len(pre)], []byte("awalan")) || !bytes.Equal(out[len(pre):], want) {
		t.Fatal("Seal harus meng-append ke dst")
	}
}

func FuzzSealOpen(f *testing.F) {
	f.Add([]byte("halo"), []byte("ad"), byte(1))
	f.Add([]byte{}, []byte{}, byte(0))
	f.Fuzz(func(t *testing.T, pt, ad []byte, flip byte) {
		a, _ := NewAEAD(katKey)
		ct := a.Seal(nil, katNonce, pt, ad)
		got, err := a.Open(nil, katNonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatal("round-trip gagal")
		}
		if flip != 0 {
			c := append([]byte(nil), ct...)
			c[int(flip)%len(c)] ^= 1
			if _, err := a.Open(nil, katNonce, c, ad); err == nil {
				t.Fatal("ciphertext diubah tapi diterima")
			}
		}
	})
}

func BenchmarkPermute24(b *testing.B) {
	var s State
	b.SetBytes(StateSize)
	for i := 0; i < b.N; i++ {
		s.Permute(Rounds)
	}
}

func BenchmarkHash1K(b *testing.B) {
	data := make([]byte, 1024)
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		Sum384(data)
	}
}

func BenchmarkSeal1K(b *testing.B) {
	a, _ := NewAEAD(katKey)
	pt := make([]byte, 1024)
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		a.Seal(nil, katNonce, pt, nil)
	}
}

// Jalur cepat (permute, sebaris) harus identik bit demi bit dengan definisi per ronde (Round).
func TestPermuteFastMatchesRound(t *testing.T) {
	var seed State
	for i := range seed {
		seed[i] = uint64(i)*0x9e3779b97f4a7c15 + 1
	}
	for trial := 0; trial < 200; trial++ {
		for rounds := 0; rounds <= MaxRounds; rounds += 1 + trial%7 {
			a, b := seed, seed
			a.Permute(rounds)
			for r := 0; r < rounds; r++ {
				b.Round(r)
			}
			if a != b {
				t.Fatalf("trial %d, %d ronde: jalur cepat beda dengan Round", trial, rounds)
			}
		}
		seed.Permute(3)
	}
}

func TestXOFKAT(t *testing.T) {
	for _, v := range xofKATs {
		x := NewXOF()
		x.Write(katBytes(v.msgLen, 21))
		out := make([]byte, v.outLen)
		x.Read(out)
		if hex.EncodeToString(out) != v.out {
			t.Fatalf("XOF msg=%d out=%d: tidak cocok referensi", v.msgLen, v.outLen)
		}
		// keluaran dibaca sepotong-sepotong harus sama
		y := NewXOF()
		for i := 0; i < v.msgLen; i++ {
			y.Write(katBytes(v.msgLen, 21)[i : i+1])
		}
		var got []byte
		for len(got) < v.outLen {
			c := make([]byte, min(7, v.outLen-len(got)))
			y.Read(c)
			got = append(got, c...)
		}
		if hex.EncodeToString(got) != v.out {
			t.Fatalf("XOF streaming msg=%d: tidak cocok", v.msgLen)
		}
	}
	x := NewXOF()
	x.Read(make([]byte, 5))
	x.Reset()
	x.Write(katBytes(3, 21))
	o := make([]byte, 32)
	x.Read(o)
	if hex.EncodeToString(o) != xofKATs[2].out {
		t.Fatal("XOF.Reset tidak kembali ke awal")
	}
}

func TestMACKAT(t *testing.T) {
	key := make([]byte, MACKeySize)
	for i := range key {
		key[i] = byte(i)
	}
	for _, v := range macKATs {
		m, err := NewMAC(key, v.outLen)
		if err != nil {
			t.Fatal(err)
		}
		m.Write(katBytes(v.msgLen, 31))
		if got := hex.EncodeToString(m.Sum(nil)); got != v.out {
			t.Fatalf("MAC msg=%d out=%d: tidak cocok referensi", v.msgLen, v.outLen)
		}
		m.Reset()
		m.Write(katBytes(v.msgLen, 31))
		if got := hex.EncodeToString(m.Sum(nil)); got != v.out {
			t.Fatal("MAC.Reset tidak kembali ke state berkunci")
		}
	}
	if _, err := NewMAC(key[:31], 32); err == nil {
		t.Fatal("key 31 byte diterima")
	}
	// domain terpisah: MAC dengan key nol != hash, XOF != hash
	m, _ := NewMAC(make([]byte, 32), 48)
	h := Sum384(nil)
	if bytes.Equal(m.Sum(nil), h[:]) {
		t.Fatal("MAC key nol sama dengan hash")
	}
	x := NewXOF()
	xo := make([]byte, 48)
	x.Read(xo)
	if bytes.Equal(xo, h[:]) {
		t.Fatal("XOF sama dengan hash")
	}
}

func BenchmarkOpen1K(b *testing.B) {
	a, _ := NewAEAD(make([]byte, KeySize))
	nonce := make([]byte, NonceSize)
	ct := a.Seal(nil, nonce, make([]byte, 1024), nil)
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		a.Open(nil, nonce, ct, nil)
	}
}

func BenchmarkXOF1K(b *testing.B) {
	out := make([]byte, 1024)
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		x := NewXOF()
		x.Read(out)
	}
}

func BenchmarkMAC1K(b *testing.B) {
	m, _ := NewMAC(make([]byte, MACKeySize), 32)
	msg := make([]byte, 1024)
	b.SetBytes(1024)
	for i := 0; i < b.N; i++ {
		m.Reset()
		m.Write(msg)
		m.Sum(nil)
	}
}
