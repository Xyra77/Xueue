package xueue

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func genKeys(t testing.TB, n int) []*RecipientPrivateKey {
	ks := make([]*RecipientPrivateKey, n)
	for i := range ks {
		k, err := GenerateRecipientKey()
		if err != nil {
			t.Fatal(err)
		}
		ks[i] = k
	}
	return ks
}

func pubs(ks []*RecipientPrivateKey) []*RecipientPublicKey {
	p := make([]*RecipientPublicKey, len(ks))
	for i, k := range ks {
		p[i] = k.Public()
	}
	return p
}

// ---------------------------------------------------------------- GF(2^8) dan Shamir

func TestGF256(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatal("invers salah untuk", a)
		}
	}
	if gfMul(0x57, 0x83) != 0xc1 { // contoh FIPS-197 4.2
		t.Fatal("perkalian GF salah")
	}
}

func TestShamirAllSubsets(t *testing.T) {
	secret := randBytes(32)
	sh, err := shamirSplit(secret, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	for a := 0; a < 5; a++ {
		for b := a + 1; b < 5; b++ {
			for c := b + 1; c < 5; c++ {
				got := shamirCombine([]byte{byte(a + 1), byte(b + 1), byte(c + 1)}, [][]byte{sh[a], sh[b], sh[c]})
				if !bytes.Equal(got, secret) {
					t.Fatal("subset", a, b, c)
				}
			}
		}
	}
	// dua bagian (di bawah ambang) memberi nilai lain
	if bytes.Equal(shamirCombine([]byte{1, 2}, [][]byte{sh[0], sh[1]}), secret) {
		t.Fatal("dua bagian membuka rahasia dengan ambang 3")
	}
}

// ---------------------------------------------------------------- XTH1

func makeTh(t *testing.T, ks []*RecipientPrivateKey, k int, msg []byte) []byte {
	var buf bytes.Buffer
	w, err := NewThresholdWriter(&buf, pubs(ks), k, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(msg)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestThresholdRoundTrip(t *testing.T) {
	ks := genKeys(t, 5)
	comb := genKeys(t, 1)[0]
	msg := randBytes(200000)
	f := makeTh(t, ks, 3, msg)
	if DetectFormat(f) != FormatXTH1 {
		t.Fatal("deteksi format")
	}
	// tiap pemegang mengirim bagiannya, terenkripsi, ke penggabung
	var got []*Share
	for _, i := range []int{4, 0, 2} {
		s, err := ThresholdShare(bytes.NewReader(f), ks[i])
		if err != nil {
			t.Fatal(err)
		}
		if s.Index != i+1 {
			t.Fatal("indeks", s.Index)
		}
		sealed, err := s.Seal(comb.Public())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenShare(sealed, ks[1]); err != ErrNotRecipient {
			t.Fatal("bagian terbaca oleh selain penggabung:", err)
		}
		o, err := OpenShare(sealed, comb)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, o)
	}
	r, err := NewThresholdReader(bytes.NewReader(f), got, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(out, msg) {
		t.Fatal("isi", err)
	}
	if _, err := NewThresholdReader(bytes.NewReader(f), got[:2], nil); err != ErrNotEnoughShares {
		t.Fatal("dua dari tiga:", err)
	}
	if _, err := NewStdRecipientReader(bytes.NewReader(f), ks[0], nil); err == nil {
		t.Fatal("satu penerima membuka file ambang sebagai XRC3")
	}
}

func TestThresholdAttacks(t *testing.T) {
	ks := genKeys(t, 3)
	f := makeTh(t, ks, 2, []byte("rahasia bersama"))
	other := makeTh(t, ks, 2, []byte("file lain"))
	share := func(f []byte, i int) *Share {
		s, err := ThresholdShare(bytes.NewReader(f), ks[i])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := share(f, 0), share(f, 1)
	if _, err := NewThresholdReader(bytes.NewReader(f), []*Share{a, share(other, 1)}, nil); err != ErrShareMismatch {
		t.Fatal("bagian file lain:", err)
	}
	if _, err := NewThresholdReader(bytes.NewReader(f), []*Share{a, a}, nil); err != ErrShareMismatch {
		t.Fatal("bagian ganda:", err)
	}
	bad := *b
	bad.Value[3] ^= 1
	if _, err := NewThresholdReader(bytes.NewReader(f), []*Share{a, &bad}, nil); err != ErrWrongKey {
		t.Fatal("bagian dipalsukan:", err)
	}
	stranger := genKeys(t, 1)[0]
	if _, err := ThresholdShare(bytes.NewReader(f), stranger); err != ErrNotRecipient {
		t.Fatal("orang luar:", err)
	}
	// header diubah: FileID berubah, bagian lama tidak cocok
	g := append([]byte(nil), f...)
	g[100] ^= 1
	if _, err := NewThresholdReader(bytes.NewReader(g), []*Share{a, b}, nil); err != ErrShareMismatch {
		t.Fatal("header diubah:", err)
	}
	// isi diubah
	h := append([]byte(nil), f...)
	h[len(h)-20] ^= 1
	r, err := NewThresholdReader(bytes.NewReader(h), []*Share{a, b}, nil)
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if err == nil {
		t.Fatal("isi diubah lolos")
	}
	if _, err := NewThresholdWriter(io.Discard, pubs(ks), 1, nil); err == nil {
		t.Fatal("ambang 1 diterima")
	}
}

// ---------------------------------------------------------------- XTL1

func TestTimeLockRoundTrip(t *testing.T) {
	msg := randBytes(50000)
	var buf bytes.Buffer
	w, err := NewTimeLockWriter(&buf, 20000, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(msg)
	w.Close()
	f := buf.Bytes()
	if DetectFormat(f) != FormatXTL1 {
		t.Fatal("deteksi format")
	}
	r := bytes.NewReader(f)
	p, err := ReadTimeLockPuzzle(r)
	if err != nil || p.T != 20000 {
		t.Fatal(err)
	}
	// berhenti di tengah, simpan status, lanjutkan
	stop := make(chan struct{})
	close(stop)
	half, err := p.Solve(&TimeLockState{Y: p.X}, nil, nil)
	_ = half
	st := &TimeLockState{Y: p.X}
	part := &TimeLockPuzzle{T: 7000, N: p.N, X: p.X, header: p.header}
	st, err = part.Solve(st, nil, nil)
	if err != nil || st.Done != 7000 {
		t.Fatal(err)
	}
	st2, err := UnmarshalTimeLockState(p.MarshalState(st), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.OpenTimeLock(r, st2, nil); err == nil {
		t.Fatal("dibuka sebelum selesai")
	}
	fin, err := p.Solve(st2, nil, nil)
	if err != nil || fin.Done != p.T || fin.Y.Cmp(half.Y) != 0 {
		t.Fatal("lanjutan berbeda dari sekali jalan", err)
	}
	sr, err := p.OpenTimeLock(r, fin, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(sr)
	if err != nil || !bytes.Equal(out, msg) {
		t.Fatal("isi", err)
	}
	// header diubah (t, x, atau hash titik periksa): puzzle palsu ketahuan di titik periksa, atau kunci ditolak
	for _, pos := range []int{15, 16 + tlBytes + 100, tlBaseLen + 5} {
		g := append([]byte(nil), f...)
		g[pos] ^= 1
		rr := bytes.NewReader(g)
		pp, err := ReadTimeLockPuzzle(rr)
		if err != nil {
			continue // format tidak sah
		}
		s, err := pp.Solve(nil, nil, nil)
		if err == nil {
			_, err = pp.OpenTimeLock(rr, s, nil)
		}
		if err == nil {
			t.Fatal("header diubah lolos:", pos)
		}
		if pos != 15 && !errors.Is(err, ErrTimeLockFake) {
			t.Fatal("harus ketahuan di titik periksa:", pos, err)
		}
	}
}

// Puzzle palsu (dibuat tanpa phi(N)) ketahuan di titik periksa pertama, t/4096, bukan di akhir.
func TestTimeLockFakeDetectedEarly(t *testing.T) {
	var buf bytes.Buffer
	w, _ := NewTimeLockWriter(&buf, 1<<20, nil)
	w.Write([]byte("x"))
	w.Close()
	f := buf.Bytes()
	if f[4] != 2 {
		t.Fatal("versi")
	}
	f[16+tlBytes+50] ^= 4 // x diganti: semua nilai antara jadi lain
	p, err := ReadTimeLockPuzzle(bytes.NewReader(f))
	if err != nil {
		t.Fatal(err)
	}
	if p.Checkpoints() < 30 {
		t.Fatal("titik periksa:", p.Checkpoints())
	}
	st, err := p.Solve(nil, nil, nil)
	if !errors.Is(err, ErrTimeLockFake) || st.Done != (1<<20)/4096 {
		t.Fatal("harus ketahuan di t/4096:", st.Done, err)
	}
}

// File versi 1 (tanpa titik periksa, dari 0.2.0) tetap bisa dibuka.
func TestTimeLockV1Compat(t *testing.T) {
	var buf bytes.Buffer
	w, _ := NewTimeLockWriter(&buf, 3000, nil)
	w.Write([]byte("lama"))
	w.Close()
	f := buf.Bytes()
	p, _ := ReadTimeLockPuzzle(bytes.NewReader(f))
	st, err := p.Solve(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// bangun ulang sebagai v1: dasar dengan ver=1, tanpa blok titik periksa, isi dienkripsi ulang dengan kunci v1
	base := append([]byte(nil), f[:tlBaseLen]...)
	base[4] = 1
	var v1 bytes.Buffer
	v1.Write(base)
	sw, _ := newStdWriter(&v1, tlKey(base, st.Y), randBytes(32), (*StdOptions)(nil).get(), 0, Argon2Params{}, base)
	sw.Write([]byte("lama"))
	sw.Close()
	r := bytes.NewReader(v1.Bytes())
	p1, err := ReadTimeLockPuzzle(r)
	if err != nil || p1.Checkpoints() != 0 {
		t.Fatal(err)
	}
	s1, _ := p1.Solve(nil, nil, nil)
	sr, err := p1.OpenTimeLock(r, s1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(sr); string(got) != "lama" {
		t.Fatal("isi v1")
	}
}

func FuzzTimeLockHeader(f *testing.F) {
	f.Add(make([]byte, tlBaseLen+1))
	f.Fuzz(func(t *testing.T, b []byte) {
		ReadTimeLockPuzzle(bytes.NewReader(b))
	})
}

// ---------------------------------------------------------------- XDN1

func fastDeniable(t testing.TB) {
	old := dnArgon
	dnArgon = Argon2Params{Time: 1, MemoryKiB: 64, Parallelism: 1}
	t.Cleanup(func() { dnArgon = old })
}

func TestDeniableTwoContents(t *testing.T) {
	fastDeniable(t)
	real, decoy := randBytes(150000), randBytes(140000)
	var buf bytes.Buffer
	err := WriteDeniable(&buf,
		DeniableContent{Password: []byte("rahasia"), Data: bytes.NewReader(real), Size: int64(len(real))},
		DeniableContent{Password: []byte("umpan"), Data: bytes.NewReader(decoy), Size: int64(len(decoy))})
	if err != nil {
		t.Fatal(err)
	}
	f := buf.Bytes()
	if int64(len(f)) != DeniableSize(150000) {
		t.Fatal("ukuran", len(f))
	}
	if DetectFormat(f) != "" {
		t.Fatal("XDN1 tidak boleh bisa dikenali")
	}
	for pw, want := range map[string][]byte{"rahasia": real, "umpan": decoy} {
		d, err := OpenDeniable(bytes.NewReader(f), int64(len(f)), []byte(pw))
		if err != nil {
			t.Fatal(pw, err)
		}
		got, err := io.ReadAll(d)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal(pw, "isi", err)
		}
	}
	if _, err := OpenDeniable(bytes.NewReader(f), int64(len(f)), []byte("tebakan")); err != ErrWrongPassword {
		t.Fatal(err)
	}
	g := append([]byte(nil), f...)
	g[len(g)-5] ^= 1
	g[32+dnCt+7] ^= 1
	for _, pw := range []string{"rahasia", "umpan"} {
		d, err := OpenDeniable(bytes.NewReader(g), int64(len(g)), []byte(pw))
		if err == nil {
			_, err = io.ReadAll(d)
		}
		if err == nil {
			t.Fatal("diubah tetapi lolos:", pw)
		}
	}
}

// File berisi satu isi tampak sama (ukuran, tidak ada struktur) dengan file berisi dua isi.
func TestDeniableSingleLooksSame(t *testing.T) {
	fastDeniable(t)
	msg := randBytes(100000)
	var one, two bytes.Buffer
	WriteDeniable(&one, DeniableContent{Password: []byte("a"), Data: bytes.NewReader(msg), Size: 100000})
	WriteDeniable(&two,
		DeniableContent{Password: []byte("a"), Data: bytes.NewReader(msg), Size: 100000},
		DeniableContent{Password: []byte("b"), Data: bytes.NewReader(msg), Size: 100000})
	if one.Len() != two.Len() {
		t.Fatal("ukuran berbeda", one.Len(), two.Len())
	}
	// frekuensi byte kedua slot mendekati seragam (chi-kuadrat 255 derajat bebas, batas longgar)
	for _, f := range [][]byte{one.Bytes(), two.Bytes()} {
		n := (len(f) - 32) / 2
		for j := 0; j < 2; j++ {
			var cnt [256]float64
			for _, c := range f[32+j*n : 32+(j+1)*n] {
				cnt[c]++
			}
			e, chi := float64(n)/256, 0.0
			for _, c := range cnt {
				chi += (c - e) * (c - e) / e
			}
			if chi > 400 {
				t.Fatal("slot tidak tampak acak, chi =", chi)
			}
		}
	}
	d, err := OpenDeniable(bytes.NewReader(one.Bytes()), int64(one.Len()), []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(d)
	if !bytes.Equal(got, msg) {
		t.Fatal("isi tunggal")
	}
}

func TestDeniableErrors(t *testing.T) {
	fastDeniable(t)
	if err := WriteDeniable(io.Discard,
		DeniableContent{Password: []byte("x"), Data: bytes.NewReader(nil)},
		DeniableContent{Password: []byte("x"), Data: bytes.NewReader(nil)}); err == nil {
		t.Fatal("password sama diterima")
	}
	if err := WriteDeniable(io.Discard, DeniableContent{Password: []byte("x"), Data: bytes.NewReader([]byte("pendek")), Size: 100}); err == nil {
		t.Fatal("sumber lebih pendek dari Size diterima")
	}
	var buf bytes.Buffer
	WriteDeniable(&buf, DeniableContent{Password: []byte("x"), Data: bytes.NewReader(nil), Size: 0})
	d, err := OpenDeniable(bytes.NewReader(buf.Bytes()), int64(buf.Len()), []byte("x"))
	if err != nil || d.Size() != 0 {
		t.Fatal("isi kosong", err)
	}
	if _, err := OpenDeniable(bytes.NewReader(buf.Bytes()[:100]), 100, []byte("x")); err == nil {
		t.Fatal("file terpotong")
	}
}

func FuzzDeniableOpen(f *testing.F) {
	fastDeniable(f)
	var buf bytes.Buffer
	WriteDeniable(&buf, DeniableContent{Password: []byte("pw"), Data: bytes.NewReader([]byte("isi")), Size: 3})
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := OpenDeniable(bytes.NewReader(b), int64(len(b)), []byte("pw"))
		if err == nil {
			io.ReadAll(d)
		}
	})
}
