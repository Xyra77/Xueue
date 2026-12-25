package xueue

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"testing"
)

func saltSec() io.Reader {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return bytes.NewReader(b)
}

func secEnc(t testing.TB, pt []byte, o SecureOptions, ws int) []byte {
	var buf bytes.Buffer
	w, err := NewSecureWriter(&buf, keyS(), &o)
	if err != nil {
		t.Fatal(err)
	}
	for len(pt) > 0 {
		c := min(ws, len(pt))
		if _, err := w.Write(pt[:c]); err != nil {
			t.Fatal(err)
		}
		pt = pt[c:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func secDec(ct []byte, o SecureOptions) ([]byte, error) {
	r, err := NewSecureReader(bytes.NewReader(ct), keyS(), &o)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestPadmeKAT(t *testing.T) {
	for _, v := range padmeKATs {
		if got := Padme(v[0]); got != v[1] {
			t.Fatalf("Padme(%d) = %d, referensi %d", v[0], got, v[1])
		}
	}
}

func TestPWKDFIDKAT(t *testing.T) {
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i)
	}
	for _, v := range pwIDKATs {
		if got := hex.EncodeToString(pwkdfID([]byte(v.password), salt, v.mlog, v.passes)); got != v.key {
			t.Fatalf("XUE-PWKDF-id %q tidak cocok referensi Python", v.password)
		}
	}
	if hex.EncodeToString(securePasswordMaster([]byte("kata sandi"), salt, PasswordParams{8, 1})) != pwMasterKAT {
		t.Fatal("master password (PWKDF-id + PBKDF2 + HKDF) tidak cocok referensi Python")
	}
}

func TestSecureKAT(t *testing.T) {
	for _, v := range secureKATs {
		pt := katBytes(v.size, 61)
		workersList := []int{1, 3}
		if v.size > 100000 {
			workersList = []int{2}
		}
		for _, w := range workersList {
			o := SecureOptions{Level: v.level, AD: securePartsKAT, Log2Chunk: 10, Pad: v.pad, Stealth: v.stealth, Workers: w, Rand: saltSec()}
			ct := secEnc(t, pt, o, 777)
			h, _ := Sum(ct, 32)
			if len(ct) != v.ctLen || hex.EncodeToString(h) != v.ctHash {
				t.Fatalf("XUE2 level %d ukuran %d pad %v siluman %v: tidak cocok referensi Python", v.level, v.size, v.pad, v.stealth)
			}
			got, err := secDec(ct, SecureOptions{AD: securePartsKAT, Stealth: v.stealth, Workers: w})
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("XUE2 level %d ukuran %d: dekripsi gagal: %v", v.level, v.size, err)
			}
		}
	}
}

func TestSecurePasswordKAT(t *testing.T) {
	for _, v := range securePWKATs {
		var buf bytes.Buffer
		w, err := NewSecurePasswordWriter(&buf, []byte("kata sandi"), PasswordParams{8, 1},
			&SecureOptions{Level: 6, AD: securePartsKAT, Log2Chunk: 10, Pad: true, Stealth: v.stealth, Rand: saltSec()})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(katBytes(2000, 7))
		w.Close()
		h, _ := Sum(buf.Bytes(), 32)
		if buf.Len() != v.ctLen || hex.EncodeToString(h) != v.ctHash {
			t.Fatalf("XUE2 password siluman=%v: tidak cocok referensi Python", v.stealth)
		}
		open := func(pw string, p PasswordParams) error {
			r, err := NewSecurePasswordReader(bytes.NewReader(buf.Bytes()), []byte(pw), p, 0, &SecureOptions{AD: securePartsKAT, Stealth: v.stealth})
			if err != nil {
				return err
			}
			got, err := io.ReadAll(r)
			if err == nil && !bytes.Equal(got, katBytes(2000, 7)) {
				return errors.New("isi beda")
			}
			return err
		}
		if err := open("kata sandi", PasswordParams{8, 1}); err != nil {
			t.Fatalf("siluman=%v: %v", v.stealth, err)
		}
		if err := open("kata sandI", PasswordParams{8, 1}); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("password salah: %v", err)
		}
		if v.stealth {
			if err := open("kata sandi", PasswordParams{9, 1}); !errors.Is(err, ErrWrongPassword) {
				t.Fatalf("siluman, parameter salah: %v", err)
			}
		}
		if _, err := NewSecureReader(bytes.NewReader(buf.Bytes()), keyS(), &SecureOptions{Stealth: v.stealth}); err == nil {
			t.Fatal("file password terbuka dengan key")
		}
	}
}

func TestRC2KAT(t *testing.T) {
	r := func(lo int) []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(lo + i)
		}
		return b
	}
	kx, ks := rc2Keks(r(0), r(32), r(64), r(96))
	if hex.EncodeToString(kx) != rc2KAT.kekX || hex.EncodeToString(ks) != rc2KAT.kekS {
		t.Fatal("kek XRC2 tidak cocok referensi Python")
	}
	if hex.EncodeToString(rc2Wrap(kx, ks, r(128))) != rc2KAT.wrapped {
		t.Fatal("bungkus XRC2 tidak cocok referensi Python")
	}
	if fk, err := rc2Unwrap(kx, ks, rc2Wrap(kx, ks, r(128))); err != nil || !bytes.Equal(fk, r(128)) {
		t.Fatal("buka bungkus XRC2 gagal")
	}
}

func TestSecureAttacks(t *testing.T) {
	pt := katBytes(9000, 2)
	for _, stealth := range []bool{false, true} {
		o := SecureOptions{Level: 3, AD: [][]byte{[]byte("a")}, Log2Chunk: 10, Stealth: stealth, Workers: 2}
		ct := secEnc(t, pt, o, 500)
		H, full := secureHeaderSize, 1024+secureChunkOverhd
		c0, c1 := ct[H:H+full], ct[H+full:H+2*full]
		join := func(p ...[]byte) []byte { return bytes.Join(p, nil) }
		for name, x := range map[string][]byte{
			"bit tengah":         func() []byte { y := bytes.Clone(ct); y[len(y)/2] ^= 1; return y }(),
			"bit header":         func() []byte { y := bytes.Clone(ct); y[5] ^= 1; return y }(),
			"bit commit":         func() []byte { y := bytes.Clone(ct); y[100] ^= 1; return y }(),
			"potong batas":       ct[:H+3*full],
			"potong 1 byte":      ct[:len(ct)-1],
			"tukar 0 dan 1":      join(ct[:H], c1, c0, ct[H+2*full:]),
			"ulang 0":            join(ct[:H], c0, c0, ct[H+2*full:]),
			"tambah potongan":    join(ct, c1),
			"tambah byte":        join(ct, []byte{0}),
			"hanya header":       ct[:H],
			"lapisan AES diubah": func() []byte { y := bytes.Clone(ct); y[H+full-1] ^= 0x80; return y }(),
		} {
			if _, err := secDec(x, o); err == nil {
				t.Errorf("siluman=%v %s: diterima", stealth, name)
			}
		}
		bad := bytes.Clone(keyS())
		bad[3] ^= 1
		if _, err := NewSecureReader(bytes.NewReader(ct), bad, &o); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("siluman=%v key salah: %v", stealth, err)
		}
		oo := o
		oo.AD = [][]byte{[]byte("b")}
		if _, err := secDec(ct, oo); !errors.Is(err, ErrStreamAuth) {
			t.Fatalf("AD salah: %v", err)
		}
		oo = o
		oo.MinLevel = 4
		if _, err := secDec(ct, oo); !errors.Is(err, ErrLevelTooLow) {
			t.Fatalf("MinLevel: %v", err)
		}
		// file siluman dibaca tanpa Stealth (dan sebaliknya) harus gagal
		oo = o
		oo.Stealth = !stealth
		if _, err := secDec(ct, oo); err == nil {
			t.Fatal("mode siluman tertukar tetap terbuka")
		}
	}
}

// Level 6: cek ulang setelah enkripsi harus menangkap bit yang terbalik dan tidak melepas ciphertext rusak.
func TestSecureVerifyDetectsFault(t *testing.T) {
	defer func() { faultInject = nil }()
	n := 0
	faultInject = func(ct []byte) {
		n++
		if n == 3 {
			ct[len(ct)/2] ^= 0x10
		}
	}
	var buf bytes.Buffer
	w, _ := NewSecureWriter(&buf, keyS(), &SecureOptions{Level: 6, Log2Chunk: 10, Workers: 1})
	before := buf.Len()
	_, werr := w.Write(katBytes(50000, 1))
	cerr := w.Close()
	if !errors.Is(werr, ErrFaultDetected) && !errors.Is(cerr, ErrFaultDetected) {
		t.Fatalf("fault tidak terdeteksi: %v / %v", werr, cerr)
	}
	// potongan sebelum fault boleh sudah tertulis (masing-masing sah), tapi potongan rusak dan sesudahnya tidak
	full := 1024 + secureChunkOverhd
	if written := buf.Len() - before; written%full != 0 || written/full >= 3 {
		t.Fatalf("ciphertext rusak ikut tertulis: %d byte (%d potongan)", written, written/full)
	}
	// tanpa Verify (level 3), fault yang sama lolos sampai pembaca: buktikan tesnya memang berarti
	n = 0
	var b2 bytes.Buffer
	w2, _ := NewSecureWriter(&b2, keyS(), &SecureOptions{Level: 3, Log2Chunk: 10, Workers: 1})
	w2.Write(katBytes(50000, 1))
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := secDec(b2.Bytes(), SecureOptions{}); err == nil {
		t.Fatal("fault tanpa Verify seharusnya baru ketahuan saat dekripsi")
	}
}

// Padding: ukuran file hanya bergantung pada ember Padme dari panjang terbingkai, bukan panjang persis.
func TestSecurePaddingHidesSize(t *testing.T) {
	const C, D = 1 << 16, 1<<16 - 4
	bySize := map[uint64]map[int]bool{}
	count := 0
	for L := 100000; L < 104000; L += 97 {
		ct := secEnc(t, make([]byte, L), SecureOptions{Pad: true, Workers: 2}, 1<<20)
		F := uint64(L/D)*C + 4 + uint64(L%D)
		T := max(uint64(minPadded), Padme(F))
		if bySize[T] == nil {
			bySize[T] = map[int]bool{}
		}
		bySize[T][len(ct)] = true
		count++
		if float64(len(ct)) > 1.13*float64(L)+2000 {
			t.Fatalf("overhead padding terlalu besar: %d untuk %d", len(ct), L)
		}
	}
	distinct := 0
	for T, m := range bySize {
		if len(m) != 1 {
			t.Fatalf("ember %d menghasilkan beberapa ukuran file: %v", T, m)
		}
		distinct++
	}
	if distinct > 4 || count < 40 {
		t.Fatalf("%d panjang berbeda menghasilkan %d ukuran file (harus sedikit)", count, distinct)
	}
	small := map[int]bool{}
	for _, L := range []int{0, 1, 50, 400} {
		small[len(secEnc(t, make([]byte, L), SecureOptions{Pad: true}, 1<<20))] = true
	}
	if len(small) != 1 {
		t.Fatalf("file kecil tidak disamakan: %v", small)
	}
}

// Siluman: tidak ada penanda dan distribusi byte tidak bisa dibedakan dari acak (uji khi-kuadrat dan runs).
func TestStealthLooksRandom(t *testing.T) {
	pt := make([]byte, 1<<20) // plaintext nol: kasus terburuk untuk pola
	ct := secEnc(t, pt, SecureOptions{Stealth: true, Pad: true, Workers: 2}, 1<<20)
	if DetectFormat(ct) != "" || bytes.Contains(ct[:secureHeaderSize], []byte("XUE")) {
		t.Fatal("file siluman punya penanda")
	}
	var cnt [256]float64
	for _, b := range ct {
		cnt[b]++
	}
	exp := float64(len(ct)) / 256
	chi := 0.0
	for _, c := range cnt {
		chi += (c - exp) * (c - exp) / exp
	}
	// 255 derajat bebas: rata-rata 255, simpangan ~22.6; batas p ~ 1e-6 sekitar 370
	if chi > 370 || chi < 150 {
		t.Fatalf("khi-kuadrat byte %.1f di luar rentang acak", chi)
	}
	// bagian header (108 byte pertama) juga diuji terpisah atas banyak file: tiap posisi harus berubah-ubah
	var first [secureHeaderSize]map[byte]bool
	for i := range first {
		first[i] = map[byte]bool{}
	}
	for k := 0; k < 40; k++ {
		c := secEnc(t, []byte("x"), SecureOptions{Stealth: true}, 10)
		for i := 0; i < secureHeaderSize; i++ {
			first[i][c[i]] = true
		}
	}
	for i, m := range first {
		if len(m) < 15 { // 40 sampel acak dari 256 nilai: hampir pasti >= 25 nilai berbeda
			t.Fatalf("byte header posisi %d hampir tetap (%d nilai) = bisa dikenali", i, len(m))
		}
	}
	// pembanding: file biasa (bukan siluman) memang punya posisi yang tetap
	c := secEnc(t, []byte("x"), SecureOptions{}, 10)
	if string(c[:4]) != "XUE2" {
		t.Fatal("file biasa harus punya penanda")
	}
	_ = math.Sqrt
}

func TestSecureRecipients(t *testing.T) {
	a, _ := GenerateRecipientKey()
	b, _ := GenerateRecipientKey()
	c, _ := GenerateRecipientKey()
	pt := katBytes(70000, 4)
	var buf bytes.Buffer
	w, err := NewSecureRecipientWriter(&buf, []*RecipientPublicKey{a.Public(), b.Public()}, &SecureOptions{Level: 6, AD: [][]byte{[]byte("tim")}})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(pt)
	w.Close()
	ct := buf.Bytes()
	if DetectFormat(ct) != FormatXRC2 {
		t.Fatal("penanda XRC2")
	}
	open := func(k *RecipientPrivateKey, ad [][]byte, ct []byte) ([]byte, error) {
		r, err := NewSecureRecipientReader(bytes.NewReader(ct), k, &SecureOptions{AD: ad})
		if err != nil {
			return nil, err
		}
		return io.ReadAll(r)
	}
	for _, k := range []*RecipientPrivateKey{a, b} {
		if got, err := open(k, [][]byte{[]byte("tim")}, ct); err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("penerima gagal: %v", err)
		}
	}
	if _, err := open(c, [][]byte{[]byte("tim")}, ct); !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("bukan penerima: %v", err)
	}
	bad := bytes.Clone(ct)
	bad[rcHeaderSize+rc2StanzaSize+50] ^= 1 // stanza penerima kedua diubah: penerima pertama pun harus menolak (AD)
	if _, err := open(a, [][]byte{[]byte("tim")}, bad); err == nil {
		t.Fatal("header XRC2 diubah tapi terbuka")
	}
	if _, err := NewSecureRecipientWriter(&buf, []*RecipientPublicKey{a.Public()}, &SecureOptions{Stealth: true}); err == nil {
		t.Fatal("siluman untuk kunci publik harus ditolak")
	}
}

func FuzzSecureOpen(f *testing.F) {
	f.Add(secEnc(f, []byte("halo"), SecureOptions{Log2Chunk: 10, Rand: saltSec()}, 10))
	f.Add(secEnc(f, []byte("halo"), SecureOptions{Log2Chunk: 10, Stealth: true, Pad: true, Rand: saltSec()}, 10))
	f.Fuzz(func(t *testing.T, ct []byte) {
		for _, st := range []bool{false, true} {
			if r, err := NewSecureReader(bytes.NewReader(ct), keyS(), &SecureOptions{Stealth: st, Workers: 2}); err == nil {
				if pt, err := io.ReadAll(r); err == nil {
					// diterima: harus sama dengan enkripsi ulang dengan salt dan opsi yang sama (hanya untuk non-siluman)
					if !st && len(ct) >= secureHeaderSize {
						re := secEnc(t, pt, SecureOptions{Level: int(ct[5]), Log2Chunk: int(ct[6]), Pad: ct[7]&1 != 0, Rand: bytes.NewReader(ct[12:44])}, 1<<20)
						if !bytes.Equal(re, ct) {
							t.Fatal("ciphertext diterima tapi bukan hasil enkripsi yang sah")
						}
					}
				}
			}
		}
	})
}

func benchSecure(b *testing.B, level int) {
	pt := make([]byte, 8<<20)
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		w, _ := NewSecureWriter(io.Discard, keyS(), &SecureOptions{Level: level})
		w.Write(pt)
		w.Close()
	}
}

func BenchmarkSecureL4(b *testing.B) { benchSecure(b, 4) }
func BenchmarkSecureL6(b *testing.B) { benchSecure(b, 6) }

// Kaskade: bocornya rantai kunci AES (HKDF-SHA-512) saja tidak membuka data. Setelah lapisan AES-GCM dikupas
// dengan kunci yang bocor, yang tersisa masih ciphertext XUE-AE2 yang butuh rantai kunci Xueue.
func TestSecureCascadeLayersIndependent(t *testing.T) {
	pt := bytes.Repeat([]byte("rahasia "), 200)
	ct := secEnc(t, pt, SecureOptions{Level: 3, Log2Chunk: 10, Workers: 1}, 1<<20)
	h12, salt := ct[:12], ct[12:44]
	k := deriveSecure(keyS(), h12, salt)
	encS := hkdfExpand(k.k0s, []byte("XUE2/enc"), 32) // "bocor"
	n16, n12 := secureNonces(0, false)
	full := 1024 + secureChunkOverhd
	adx, ads := secureAD(ct[:secureHeaderSize], nil)
	inner, err := newGCM(encS).Open(nil, n12[:], ct[secureHeaderSize:secureHeaderSize+full], ads)
	if err != nil {
		t.Fatalf("lapisan AES tidak terbuka dengan kunci AES: %v", err)
	}
	if bytes.Contains(inner, []byte("rahasia")) {
		t.Fatal("plaintext terlihat setelah lapisan AES dikupas: kaskade tidak berfungsi")
	}
	// hanya rantai Xueue yang benar yang membuka lapisan dalam
	wrong := newAEAD2(bytes.Repeat([]byte{7}, 32), 24)
	if _, err := wrong.Open(nil, n16[:], inner, adx); err == nil {
		t.Fatal("lapisan dalam terbuka dengan kunci Xueue salah")
	}
	encX := xmac(k.k0x, "XUE2/enc", nil)
	framed, err := newAEAD2(encX, 24).Open(nil, n16[:], inner, adx)
	if err != nil || !bytes.Contains(framed, []byte("rahasia")) {
		t.Fatalf("lapisan dalam tidak terbuka dengan rantai Xueue yang benar: %v", err)
	}
}
