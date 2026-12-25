package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// PoC I: password dari XUEUE_PASS tetap ada di lingkungan proses setelah dibaca. Proses lain milik user yang sama
// bisa membacanya lewat /proc/<pid>/environ selama xueue berjalan (bisa berjam-jam untuk XTL1), dan setiap proses
// anak mewarisinya (xueue sendiri menjalankan stty).
func TestPoC3PasswordEnvLingers(t *testing.T) {
	t.Setenv("XUEUE_PASS", "rahasia-sekali")
	pw := readPassword("", false)
	if string(pw) != "rahasia-sekali" {
		t.Fatal("password")
	}
	if v, ok := os.LookupEnv("XUEUE_PASS"); ok {
		t.Fatalf("CELAH: XUEUE_PASS masih di lingkungan proses setelah dibaca (%q)", v)
	}
}

// PoC J: plaintext ditulis ke disk sebelum seluruh file terautentikasi. Penyerang yang memotong atau mengubah ekor
// file membuat dekripsi gagal, tetapi potongan plaintext awal sudah tertulis ke berkas sementara (lalu dihapus,
// meninggalkan jejak di disk) dan terlihat selama dekripsi berjalan.
func TestPoC3PlaintextBeforeAuth(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("RAHASIA-PLAINTEXT "), 120000) // ~2 MiB
	os.WriteFile(filepath.Join(dir, "in"), data, 0o600)
	if r := run(t, dir, nil, "keygen", "-o", "k"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := run(t, dir, nil, "enc", "-std", "-k", "k", "in", "f.xue3"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	ct, _ := os.ReadFile(filepath.Join(dir, "f.xue3"))
	cmd := cliCmd(dir, "dec", "-k", "k", "-", "out")
	stdin, _ := cmd.StdinPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stdin.Write(ct[:len(ct)/2]) // separuh pertama (sah), lalu berhenti seolah file terpotong
	time.Sleep(1500 * time.Millisecond)
	leaked := 0
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".out.tmp") {
			b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			leaked += bytes.Count(b, []byte("RAHASIA-PLAINTEXT"))
		}
	}
	stdin.Close()
	cmd.Wait()
	if _, err := os.Stat(filepath.Join(dir, "out")); err == nil {
		t.Fatal("file terpotong menghasilkan keluaran")
	}
	if leaked > 0 {
		t.Fatalf("CELAH: %d potongan plaintext sudah tertulis ke disk sebelum file terautentikasi utuh", leaked)
	}
}

// startsAndStays: true bila proses masih berjalan setelah d (mis. sudah mendengarkan di port).
func startsAndStays(t *testing.T, dir string, d time.Duration, args ...string) (bool, string) {
	t.Helper()
	cmd := cliCmd(dir, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
		return false, stderr.String()
	case <-time.After(d):
		cmd.Process.Kill()
		<-done
		return true, stderr.String()
	}
}

// PoC M: kunci privat yang terbaca user lain (mis. setelah disalin atau diekstrak dari zip, izin 0644) dipakai tanpa
// peringatan. ssh menolak kunci seperti ini; xueue diam saja.
func TestPoC3KeyPermissions(t *testing.T) {
	if os.Getenv("GOOS") == "windows" || filepath.Separator == '\\' {
		t.Skip("izin Unix")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "in"), []byte("isi"), 0o600)
	if r := run(t, dir, nil, "keygen", "-o", "k"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	os.Chmod(filepath.Join(dir, "k"), 0o644)
	r := run(t, dir, nil, "enc", "-std", "-k", "k", "in", "out")
	if r.code != 0 {
		t.Fatal(r.stderr)
	}
	if !strings.Contains(r.stderr, "izin") {
		t.Fatal("CELAH: kunci rahasia berizin 0644 (terbaca semua user) dipakai tanpa peringatan")
	}
}

// PoC N: `connect -listen :port` membuka tunnel terautentikasi (memakai kunci klien pemilik) untuk SIAPA PUN di
// jaringan, tanpa peringatan. Satu salah ketik (":2222" alih-alih "127.0.0.1:2222") mengekspos server tujuan.
func TestPoC3TunnelListensEverywhere(t *testing.T) {
	dir := t.TempDir()
	if r := run(t, dir, nil, "pk-keygen", "-priv", "s.xsk", "-pub", "s.xpk"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	stays, msg := startsAndStays(t, dir, 1500*time.Millisecond, "connect", "-pub", "s.xpk", "-listen", "0.0.0.0:0", "127.0.0.1:1")
	if stays {
		t.Fatalf("CELAH: tunnel mendengarkan di semua antarmuka jaringan tanpa izin eksplisit: %s", strings.TrimSpace(msg))
	}
	if !strings.Contains(msg, "-listen-any") {
		t.Fatal("pesan penolakan tidak menjelaskan cara mengizinkan:", msg)
	}
}

// PoC O: `serve -forward` tanpa `-allow` meneruskan ke layanan internal untuk SIAPA PUN yang punya kunci publik
// server (yang memang dibagikan), tanpa peringatan. Contoh: -forward 127.0.0.1:22 membuka SSH ke internet.
func TestPoC3ForwardWithoutAllow(t *testing.T) {
	dir := t.TempDir()
	if r := run(t, dir, nil, "pk-keygen", "-priv", "s.xsk", "-pub", "s.xpk"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	stays, msg := startsAndStays(t, dir, 1500*time.Millisecond, "serve", "-sk", "s.xsk", "-listen", "127.0.0.1:0", "-forward", "127.0.0.1:1")
	if stays {
		t.Fatalf("CELAH: -forward tanpa -allow diterima diam-diam (siapa pun bisa masuk): %s", strings.TrimSpace(msg))
	}
	if !strings.Contains(msg, "-open") {
		t.Fatal("pesan penolakan tidak menjelaskan cara mengizinkan:", msg)
	}
}

// File lebih besar dari -buffer tetap terbuka (sisa ditumpahkan ke disk dengan peringatan); file terpotong yang
// sudah tumpah tidak meninggalkan berkas sementara.
func TestCLIPlainBufferSpill(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("data besar "), 300000) // ~3,3 MB
	os.WriteFile(filepath.Join(dir, "in"), data, 0o600)
	run(t, dir, nil, "keygen", "-o", "k")
	if r := run(t, dir, nil, "enc", "-std", "-k", "k", "in", "f"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	r := run(t, dir, nil, "dec", "-buffer", "1", "-k", "k", "f", "out")
	if r.code != 0 || !strings.Contains(r.stderr, "melebihi -buffer") {
		t.Fatal("dec dengan tumpahan:", r.code, r.stderr)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "out"))
	if !bytes.Equal(got, data) {
		t.Fatal("isi")
	}
	ct, _ := os.ReadFile(filepath.Join(dir, "f"))
	os.WriteFile(filepath.Join(dir, "cut"), ct[:len(ct)*3/4], 0o600)
	if r := run(t, dir, nil, "dec", "-buffer", "1", "-k", "k", "cut", "out2"); r.code == 0 {
		t.Fatal("file terpotong terbuka")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".out2") || e.Name() == "out2" {
			t.Fatal("tersisa:", e.Name())
		}
	}
}
