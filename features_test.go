package xueue

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func pwSalt() []byte {
	s := make([]byte, 24)
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func TestPWKDFKAT(t *testing.T) {
	for _, v := range pwKATs {
		k, err := DeriveKeyFromPassword([]byte(v.password), pwSalt(), PasswordParams{v.mlog, v.passes})
		if err != nil || hex.EncodeToString(k) != v.key {
			t.Fatalf("XUE-PWKDF %q m=2^%d t=%d: tidak cocok referensi Python", v.password, v.mlog, v.passes)
		}
	}
	for _, p := range []PasswordParams{{7, 1}, {31, 1}, {10, 0}, {10, 17}} {
		if _, err := DeriveKeyFromPassword([]byte("x"), pwSalt(), p); err == nil {
			t.Fatalf("parameter %+v diterima", p)
		}
	}
}

func pwEnc(t *testing.T, pw string, p PasswordParams, ad [][]byte, pt []byte) []byte {
	var buf bytes.Buffer
	w, err := NewPasswordWriter(&buf, []byte(pw), p, &StreamOptions{AD: ad})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(pt)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func pwDec(ct []byte, pw string, maxMem int, ad [][]byte) ([]byte, error) {
	r, err := NewPasswordReader(bytes.NewReader(ct), []byte(pw), maxMem, &StreamOptions{AD: ad})
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestPasswordStream(t *testing.T) {
	p := PasswordParams{10, 2}
	pt := katBytes(200000, 3)
	ad := [][]byte{[]byte("v1"), []byte("arsip")}
	ct := pwEnc(t, "kata sandi panjang", p, ad, pt)
	if DetectFormat(ct) != FormatXPW1 {
		t.Fatal("penanda format salah")
	}
	if got, err := pwDec(ct, "kata sandi panjang", 0, ad); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("round-trip gagal: %v", err)
	}
	if _, err := pwDec(ct, "kata sandi panjanG", 0, ad); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("password salah: %v", err)
	}
	if _, err := pwDec(ct, "kata sandi panjang", 0, ad[:1]); !errors.Is(err, ErrStreamAuth) {
		t.Fatalf("AD salah: %v", err)
	}
	// header diubah: salt, putaran, memori. Semua harus ditolak (kunci turunan berubah)
	for _, i := range []int{6, 8, 31} {
		x := bytes.Clone(ct)
		x[i] ^= 1
		if _, err := pwDec(x, "kata sandi panjang", 0, ad); err == nil {
			t.Fatalf("header byte %d diubah: diterima", i)
		}
	}
	// file jahat yang meminta memori raksasa ditolak sebelum KDF berjalan
	x := bytes.Clone(ct)
	x[5] = 30
	if _, err := pwDec(x, "apa saja", 0, ad); !errors.Is(err, ErrPasswordCost) {
		t.Fatalf("batas memori: %v", err)
	}
	if _, err := pwDec(ct, "kata sandi panjang", 9, ad); !errors.Is(err, ErrPasswordCost) {
		t.Fatalf("batas memori eksplisit: %v", err)
	}
	// salt acak: dua enkripsi dengan password sama tidak boleh sama
	if bytes.Equal(ct[8:32], pwEnc(t, "kata sandi panjang", p, ad, pt)[8:32]) {
		t.Fatal("salt tidak acak")
	}
}

func TestRecipientKAT(t *testing.T) {
	r := func(lo int) []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(lo + i)
		}
		return b
	}
	kek := rcKEK(r(0), r(32), r(64), r(96))
	if hex.EncodeToString(kek) != rcKAT.kek {
		t.Fatal("kek tidak cocok referensi Python")
	}
	var n [NonceSize]byte
	w := newAEAD2(kek, Rounds).Seal(nil, n[:], r(128), []byte(rcWrapAD))
	if hex.EncodeToString(w) != rcKAT.wrapped {
		t.Fatal("pembungkus kunci tidak cocok referensi Python")
	}
}

func TestRecipients(t *testing.T) {
	a, _ := GenerateRecipientKey()
	b, _ := GenerateRecipientKey()
	c, _ := GenerateRecipientKey()
	// serialisasi bolak-balik
	a2, err := ParseRecipientPrivateKey(a.Bytes())
	if err != nil || !bytes.Equal(a2.Bytes(), a.Bytes()) {
		t.Fatal("kunci privat tidak bolak-balik")
	}
	pb, err := ParseRecipientPublicKey(b.Public().Bytes())
	if err != nil || !bytes.Equal(pb.Bytes(), b.Public().Bytes()) {
		t.Fatal("kunci publik tidak bolak-balik")
	}
	if _, err := ParseRecipientPublicKey(a.Bytes()); err == nil {
		t.Fatal("kunci privat diterima sebagai publik")
	}
	pt := katBytes(150000, 9)
	ad := [][]byte{[]byte("untuk tim")}
	var buf bytes.Buffer
	w, err := NewRecipientWriter(&buf, []*RecipientPublicKey{a.Public(), pb}, &StreamOptions{AD: ad})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(pt)
	w.Close()
	ct := buf.Bytes()
	if DetectFormat(ct) != FormatXRC1 {
		t.Fatal("penanda format salah")
	}
	open := func(ct []byte, k *RecipientPrivateKey, ad [][]byte) ([]byte, error) {
		r, err := NewRecipientReader(bytes.NewReader(ct), k, &StreamOptions{AD: ad})
		if err != nil {
			return nil, err
		}
		return io.ReadAll(r)
	}
	for name, k := range map[string]*RecipientPrivateKey{"a": a, "a (dari file)": a2, "b": b} {
		if got, err := open(ct, k, ad); err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("penerima %s gagal membuka: %v", name, err)
		}
	}
	if _, err := open(ct, c, ad); !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("bukan penerima: %v", err)
	}
	if _, err := open(ct, a, nil); !errors.Is(err, ErrStreamAuth) {
		t.Fatalf("AD salah: %v", err)
	}
	// stanza ditukar urutannya / stanza b dihapus (n diubah ke 1): harus ditolak lewat AD
	h := rcHeaderSize
	s0, s1 := ct[h:h+rcStanzaSize], ct[h+rcStanzaSize:h+2*rcStanzaSize]
	swapped := bytes.Join([][]byte{ct[:h], s1, s0, ct[h+2*rcStanzaSize:]}, nil)
	if _, err := open(swapped, a, ad); err == nil {
		t.Fatal("stanza ditukar: diterima")
	}
	removed := bytes.Join([][]byte{ct[:h], s0, ct[h+2*rcStanzaSize:]}, nil)
	removed[5] = 1
	if _, err := open(removed, a, ad); err == nil {
		t.Fatal("stanza dihapus: diterima")
	}
	// stanza diubah: penerima itu tidak bisa membuka, penerima lain tetap bisa? tidak: header masuk AD
	bad := bytes.Clone(ct)
	bad[h+rcStanzaSize+40] ^= 1
	if _, err := open(bad, a, ad); err == nil {
		t.Fatal("header diubah tapi file tetap terbuka")
	}
	if _, err := NewRecipientWriter(&buf, nil, nil); err == nil {
		t.Fatal("tanpa penerima diterima")
	}
}

// Masukan sembarang ke pembaca XRC1/XPW1 tidak boleh panic.
func FuzzOpenFormats(f *testing.F) {
	k, _ := GenerateRecipientKey()
	var b bytes.Buffer
	w, _ := NewRecipientWriter(&b, []*RecipientPublicKey{k.Public()}, nil)
	w.Write([]byte("x"))
	w.Close()
	f.Add(b.Bytes())
	f.Add(pwEnc(&testing.T{}, "pw", PasswordParams{8, 1}, nil, []byte("y")))
	f.Fuzz(func(t *testing.T, ct []byte) {
		if r, err := NewRecipientReader(bytes.NewReader(ct), k, nil); err == nil {
			io.ReadAll(r)
		}
		if len(ct) > 5 && ct[5] > 12 {
			return // batasi memori KDF di fuzz
		}
		if r, err := NewPasswordReader(bytes.NewReader(ct), []byte("pw"), 12, nil); err == nil {
			io.ReadAll(r)
		}
	})
}

func BenchmarkPWKDFDefault(b *testing.B) {
	for i := 0; i < b.N; i++ {
		DeriveKeyFromPassword([]byte("pw"), pwSalt(), DefaultPasswordParams)
	}
}
