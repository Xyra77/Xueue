package xueue

// Audit rantai serangan putaran 2: format langka XTH1, XTL1, XDN1. Setiap uji gagal pada kode 0.2.0 dan lolos
// setelah perbaikan (laporan lengkap di RESULTS.txt upgrade 13).

import (
	"bytes"
	"io"
	"testing"
)

// PoC D: status penyelesaian XTL1 dari file LAIN diterima. Korban yang memakai berkas status yang tertukar (atau
// ditukar penyerang) menghabiskan seluruh waktu puzzle, baru gagal di akhir (bisa berhari-hari).
func TestPoC2TimeLockForeignState(t *testing.T) {
	mk := func() *TimeLockPuzzle {
		var buf bytes.Buffer
		w, err := NewTimeLockWriter(&buf, 5000, nil)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("x"))
		w.Close()
		p, err := ReadTimeLockPuzzle(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := mk(), mk()
	part := &TimeLockPuzzle{T: 1000, N: a.N, X: a.X, header: a.header}
	st, _ := part.Solve(nil, nil, nil)
	st.Done = 1000
	blob := a.MarshalState(st)
	if _, err := UnmarshalTimeLockState(blob, b); err == nil {
		t.Fatal("CELAH: status milik puzzle A diterima untuk puzzle B (waktu korban terbuang sampai akhir)")
	}
	if _, err := UnmarshalTimeLockState(blob, a); err != nil {
		t.Fatal("status milik sendiri ditolak:", err)
	}
}

// PoC E: ukuran XDN1 membocorkan isi kedua. Setelah korban menyerahkan password umpan, penyerang membaca panjang
// umpan dan menghitung ukuran file yang SEHARUSNYA bila hanya ada umpan. Bila berbeda, isi kedua terbukti ada.
func TestPoC2DeniableSizeLeak(t *testing.T) {
	fastDeniable(t)
	decoy, secret := randBytes(10_000), randBytes(900_000)
	var two, one bytes.Buffer
	WriteDeniable(&two,
		DeniableContent{Password: []byte("umpan"), Data: bytes.NewReader(decoy), Size: int64(len(decoy))},
		DeniableContent{Password: []byte("asli"), Data: bytes.NewReader(secret), Size: int64(len(secret))})
	WriteDeniable(&one, DeniableContent{Password: []byte("umpan"), Data: bytes.NewReader(decoy), Size: int64(len(decoy))})
	// sudut pandang penyerang: hanya tahu password umpan
	d, err := OpenDeniable(bytes.NewReader(two.Bytes()), int64(two.Len()), []byte("umpan"))
	if err != nil {
		t.Fatal(err)
	}
	if two.Len() != one.Len() {
		t.Fatalf("CELAH: umpan %d byte seharusnya menghasilkan file %d byte, file ini %d byte => isi kedua terbukti ada",
			d.Size(), one.Len(), two.Len())
	}
}

// PoC F: satu pemegang bagian XTH1 yang jahat memblokir pembukaan walau bagian jujur yang terkumpul sudah cukup.
func TestPoC2ThresholdBadShareBlocks(t *testing.T) {
	ks := genKeys(t, 3)
	msg := []byte("brankas bersama")
	f := makeTh(t, ks, 2, msg)
	var sh []*Share
	for i := range ks {
		s, err := ThresholdShare(bytes.NewReader(f), ks[i])
		if err != nil {
			t.Fatal(err)
		}
		sh = append(sh, s)
	}
	sh[0].Value[0] ^= 0xff // pemegang 1 mengirim bagian palsu
	r, err := NewThresholdReader(bytes.NewReader(f), sh, nil)
	if err != nil {
		t.Fatalf("CELAH: satu bagian palsu memblokir pembukaan walau 2 bagian jujur tersedia: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatal("isi:", err)
	}
	if r.BadShares() == nil || r.BadShares()[0] != 1 {
		t.Fatal("bagian palsu harus dilaporkan:", r.BadShares())
	}
}
