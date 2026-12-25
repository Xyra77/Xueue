package xueue

// Audit rantai serangan putaran 3. Setiap uji gagal pada 0.3.0 dan lolos setelah perbaikan (RESULTS upgrade 14).

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// PoC H: pengamat jaringan menautkan klien lintas IP. Pesan resume membawa ID sesi yang sama, tanpa enkripsi,
// setiap kali klien tersambung ulang: "laptop di IP rumah" dan "laptop di IP kampus" terbukti perangkat yang sama.
func TestPoC3ResumeLinkable(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	p := newProxy(t, e.adr)
	c, s := dialPair(t, e, p, ChannelConfig{})
	pump := func(msg string) {
		c.Write([]byte(msg))
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(s, b); err != nil {
			t.Fatal(err)
		}
	}
	pump("a")
	for i := 0; i < 2; i++ { // dua kali pindah jaringan
		p.killAll()
		pump("b")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.first) < 3 {
		t.Fatal("resume tidak tertangkap:", len(p.first))
	}
	id1 := p.first[1][4+chHdrLen : 4+chHdrLen+16]
	id2 := p.first[2][4+chHdrLen : 4+chHdrLen+16]
	if bytes.Equal(id1, id2) {
		t.Fatalf("CELAH: dua resume dari jaringan berbeda membawa pengenal terbuka yang sama %x: pengamat bisa menautkannya", id1)
	}
	// pengenal resume juga tidak boleh sama dengan ID sesi internal
	if bytes.Equal(id1, s.sid[:]) || bytes.Equal(id2, s.sid[:]) {
		t.Fatal("CELAH: ID sesi internal terlihat di jaringan")
	}
}

// PoC K: biaya KDF format password lama (XPW1) hanya dibatasi memorinya; putaran 16 pada memori maksimum tetap
// diterima, jadi file jahat menahan `xueue dec` sekitar 3,5 menit dengan batas default 1 GiB.
func TestPoC3LegacyKDFCostXPW1(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPasswordWriter(&buf, []byte("pw"), PasswordParams{MemLog2: 8, Passes: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("isi"))
	w.Close()
	f := buf.Bytes()
	f[5], f[6] = 20, 16 // 64 MiB x 16 putaran, dengan batas memori 64 MiB
	res := make(chan error, 1)
	go func() {
		_, err := NewPasswordReader(bytes.NewReader(f), []byte("pw"), 20, nil)
		res <- err
	}()
	select {
	case err := <-res:
		if err != ErrPasswordCost {
			t.Fatal("harus ErrPasswordCost:", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CELAH: XPW1 menerima 16 putaran pada memori maksimum (kerja total tak dibatasi)")
	}
}

// PoC L: sama untuk XUE2 berpassword.
func TestPoC3LegacyKDFCostXUE2(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewSecurePasswordWriter(&buf, []byte("pw"), PasswordParams{MemLog2: 8, Passes: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("isi"))
	w.Close()
	f := buf.Bytes()
	// parameter KDF XUE2 ada di byte 8 dan 9 header 12 byte
	f[8], f[9] = 20, 16
	res := make(chan error, 1)
	go func() {
		_, err := NewSecurePasswordReader(bytes.NewReader(f), []byte("pw"), PasswordParams{}, 20, nil)
		res <- err
	}()
	select {
	case err := <-res:
		if err != ErrPasswordCost {
			t.Fatal("harus ErrPasswordCost:", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CELAH: XUE2 menerima 16 putaran pada memori maksimum (kerja total tak dibatasi)")
	}
}
