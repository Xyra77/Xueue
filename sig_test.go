package xueue

import (
	"bytes"
	"io"
	"runtime"
	"sync"
	"testing"
)

func testSeed() []byte {
	s := make([]byte, SeedSize)
	for i := range s {
		s[i] = byte(i*5 + 1)
	}
	return s
}

func TestSigRoundTripAndExhaustion(t *testing.T) {
	k, err := NewPrivateKeyFromSeed(testSeed(), 3)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	for i := 0; i < 8; i++ {
		msg := katBytes(i*13, i)
		sig, err := k.Sign(msg)
		if err != nil {
			t.Fatalf("Sign #%d: %v", i, err)
		}
		if len(sig) != SignatureSize(3) {
			t.Fatalf("panjang tanda tangan %d != %d", len(sig), SignatureSize(3))
		}
		if !Verify(pub, msg, sig) {
			t.Fatalf("Verify #%d gagal", i)
		}
		if Verify(pub, append(msg, 'x'), sig) {
			t.Fatalf("pesan berbeda diterima #%d", i)
		}
	}
	if k.Remaining() != 0 {
		t.Fatal("Remaining harus 0")
	}
	if _, err := k.Sign([]byte("lagi")); err != ErrExhausted {
		t.Fatalf("harus ErrExhausted, dapat %v", err)
	}
}

func TestSigTamperAndWrongKey(t *testing.T) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 2)
	pub := k.Public()
	msg := []byte("tanda tangan ini harus tahan diutak-atik")
	sig, _ := k.Sign(msg)
	step := len(sig) / 97
	for i := 0; i < len(sig); i += step {
		c := append([]byte(nil), sig...)
		c[i] ^= 0x01
		if Verify(pub, msg, c) {
			t.Fatalf("bit di posisi %d diubah tapi diterima", i)
		}
	}
	for _, pos := range []int{0, 1, 4, 35, 36, len(sig) - 1} {
		c := append([]byte(nil), sig...)
		c[pos] ^= 0x80
		if Verify(pub, msg, c) {
			t.Fatalf("posisi penting %d diubah tapi diterima", pos)
		}
	}
	if Verify(pub, msg, sig[:len(sig)-1]) || Verify(pub, msg, append(sig, 0)) {
		t.Fatal("panjang salah diterima")
	}
	seed2 := testSeed()
	seed2[70] ^= 1
	k2, _ := NewPrivateKeyFromSeed(seed2, 2)
	if Verify(k2.Public(), msg, sig) {
		t.Fatal("kunci publik lain menerima")
	}
	// indeks daun dialihkan ke indeks lain yang sah juga harus gagal
	c := append([]byte(nil), sig...)
	c[0] ^= 1
	if Verify(pub, msg, c) {
		t.Fatal("indeks diubah tapi diterima")
	}
}

func TestSigDeterministicKeygenAndMarshal(t *testing.T) {
	a, _ := NewPrivateKeyFromSeed(testSeed(), 3)
	b, _ := NewPrivateKeyFromSeed(testSeed(), 3)
	if !bytes.Equal(a.Public().Bytes(), b.Public().Bytes()) {
		t.Fatal("seed sama harus menghasilkan kunci publik sama")
	}
	pubBytes := a.Public().Bytes()
	pub, err := ParsePublicKey(pubBytes)
	if err != nil || !bytes.Equal(pub.Bytes(), pubBytes) || len(pubBytes) != 70 {
		t.Fatalf("round-trip kunci publik gagal: %v", err)
	}
	for i := 0; i < 3; i++ {
		a.Sign([]byte{byte(i)})
	}
	blob, _ := a.MarshalBinary()
	c, err := ParsePrivateKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	if c.Remaining() != a.Remaining() || c.Remaining() != 5 {
		t.Fatalf("state indeks tidak terbawa: %d", c.Remaining())
	}
	msg := []byte("setelah dimuat ulang")
	s1, _ := a.Sign(msg)
	s2, _ := c.Sign(msg)
	if !bytes.Equal(s1, s2) {
		t.Fatal("kunci yang dimuat ulang harus menghasilkan tanda tangan yang sama")
	}
	if !Verify(pub, msg, s2) {
		t.Fatal("tanda tangan kunci hasil muat ulang tidak sah")
	}
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 1 // rusak akar pohon
	if _, err := ParsePrivateKey(bad); err == nil {
		t.Fatal("pohon rusak harus ditolak")
	}
	if _, err := ParsePrivateKey(blob[:len(blob)-1]); err == nil {
		t.Fatal("panjang salah harus ditolak")
	}
	if _, err := ParsePublicKey(pubBytes[:69]); err == nil {
		t.Fatal("kunci publik pendek harus ditolak")
	}
}

func TestSigKeygenDeterministicAcrossWorkers(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	a, _ := NewPrivateKeyFromSeed(testSeed(), 4)
	runtime.GOMAXPROCS(8)
	b, _ := NewPrivateKeyFromSeed(testSeed(), 4)
	if !bytes.Equal(a.Public().Bytes(), b.Public().Bytes()) {
		t.Fatal("jumlah worker tidak boleh mengubah kunci")
	}
	ba, _ := a.MarshalBinary()
	bb, _ := b.MarshalBinary()
	if !bytes.Equal(ba, bb) {
		t.Fatal("seluruh pohon harus identik")
	}
}

func TestConcurrentUse(t *testing.T) { // dijalankan dengan -race di CI
	a, _ := NewAEAD(katKey)
	k, _ := NewPrivateKeyFromSeed(testSeed(), 2)
	pub := k.Public()
	sig, _ := k.Sign([]byte("x"))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				pt := katBytes(i*7, g)
				ct := a.Seal(nil, katNonce, pt, nil)
				if got, err := a.Open(nil, katNonce, ct, nil); err != nil || !bytes.Equal(got, pt) {
					t.Error("AEAD paralel gagal")
					return
				}
				h := Sum384(pt)
				if h != Sum384(pt) {
					t.Error("hash paralel tidak deterministik")
					return
				}
				if !Verify(pub, []byte("x"), sig) {
					t.Error("Verify paralel gagal")
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkSigKeygenH6(b *testing.B) {
	for i := 0; i < b.N; i++ {
		NewPrivateKeyFromSeed(testSeed(), 6)
	}
}

func BenchmarkSigSign(b *testing.B) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 10)
	msg := make([]byte, 1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if k.Remaining() == 0 {
			b.StopTimer()
			k, _ = NewPrivateKeyFromSeed(testSeed(), 10)
			b.StartTimer()
		}
		k.Sign(msg)
	}
}

func BenchmarkSigVerify(b *testing.B) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 4)
	msg := make([]byte, 1024)
	sig, _ := k.Sign(msg)
	pub := k.Public()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Verify(pub, msg, sig)
	}
}

// Sign dari banyak goroutine tidak boleh pernah memakai indeks yang sama (skema berstatus).
func TestSignConcurrentNoIndexReuse(t *testing.T) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 6)
	var mu sync.Mutex
	seen := map[uint32]int{}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ { // 80 percobaan > 64 indeks: sebagian harus ErrExhausted
				sig, err := k.Sign([]byte{byte(i)})
				if err != nil {
					if err != ErrExhausted {
						t.Error(err)
					}
					continue
				}
				mu.Lock()
				seen[uint32(sig[0])|uint32(sig[1])<<8]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(seen) != 64 {
		t.Fatalf("harus tepat 64 indeks terpakai, dapat %d", len(seen))
	}
	for idx, n := range seen {
		if n != 1 {
			t.Fatalf("indeks %d dipakai %d kali", idx, n)
		}
	}
	if k.Remaining() != 0 {
		t.Fatal("Remaining harus 0")
	}
}

func TestSignAfterWipeAndNilVerify(t *testing.T) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 2)
	k.Wipe()
	if _, err := k.Sign([]byte("x")); err != ErrWiped {
		t.Fatalf("Sign setelah Wipe harus ErrWiped, dapat %v", err)
	}
	if k.Remaining() != 4 {
		t.Fatal("Sign yang ditolak tidak boleh memakai indeks")
	}
	if Verify(nil, []byte("x"), make([]byte, SignatureSize(2))) {
		t.Fatal("Verify(nil) harus false")
	}
}

// Masukan sembarang ke parser kunci dan Verify tidak boleh panic.
func FuzzParseAndVerify(f *testing.F) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 2)
	sig, _ := k.Sign([]byte("m"))
	priv, _ := k.MarshalBinary()
	f.Add(k.Public().Bytes(), sig, priv)
	f.Fuzz(func(t *testing.T, pub, sig, priv []byte) {
		if p, err := ParsePublicKey(pub); err == nil {
			Verify(p, []byte("m"), sig)
		}
		if sk, err := ParsePrivateKey(priv); err == nil {
			sk.Remaining()
			sk.Public()
		}
	})
}

type errReadSeeker struct{ io.ReadSeeker }

func (errReadSeeker) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestSignVerifyReader(t *testing.T) {
	k, _ := NewPrivateKeyFromSeed(testSeed(), 3)
	msg := katBytes(5000, 3)
	// SignReader dari posisi tengah = Sign atas sisa pesan
	r := bytes.NewReader(msg)
	r.Seek(100, io.SeekStart)
	sig, err := k.SignReader(r)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(k.Public(), msg[100:], sig) || Verify(k.Public(), msg, sig) {
		t.Fatal("SignReader tidak mulai dari posisi sekarang")
	}
	ok, err := VerifyReader(k.Public(), bytes.NewReader(msg[100:]), sig)
	if !ok || err != nil {
		t.Fatal("VerifyReader menolak tanda tangan sah")
	}
	// galat baca: tidak ada tanda tangan, dan indeksnya hangus (tidak dipakai ulang)
	before := k.Remaining()
	if s, err := k.SignReader(errReadSeeker{bytes.NewReader(msg)}); err == nil || s != nil {
		t.Fatal("galat baca tidak diteruskan")
	}
	if k.Remaining() != before-1 {
		t.Fatal("indeks dari tanda tangan yang gagal harus hangus")
	}
	if ok, err := VerifyReader(k.Public(), errReadSeeker{bytes.NewReader(msg)}, sig); ok || err == nil {
		t.Fatal("galat baca di VerifyReader tidak diteruskan")
	}
	// tanda tangan berbentuk salah: r tidak dibaca sama sekali
	if ok, err := VerifyReader(k.Public(), errReadSeeker{}, sig[:10]); ok || err != nil {
		t.Fatal("tanda tangan pendek harus (false, nil) tanpa membaca r")
	}
}
