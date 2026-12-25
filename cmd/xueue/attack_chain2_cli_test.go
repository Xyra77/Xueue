package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// PoC G: file XTL1 jahat meminta 2^42 kuadrat (sekitar 150 hari di laptop). `xueue dec` langsung mulai menghitung
// tanpa peringatan atau konfirmasi; korban yang menjalankannya di skrip atau server tertahan berbulan-bulan.
func TestPoC2TimeLockHugeT(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "in"), []byte("isi"), 0o600)
	if r := run(t, dir, nil, "enc", "-lock-t", "1000", "in", "f.xtl"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "f.xtl"))
	// header sah format lama (versi 1, tanpa titik periksa) dengan t = 2^42; isinya tidak penting
	base := append([]byte(nil), b[:528]...)
	if b[4] == 2 {
		b = append(base, b[529+32*int(b[528]):]...)
	}
	b[4] = 1
	binary.BigEndian.PutUint64(b[8:], 1<<42)
	os.WriteFile(filepath.Join(dir, "jahat.xtl"), b, 0o600)
	cmd := cliCmd(dir, "dec", "jahat.xtl", "out")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Start()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dec 2^42 kuadrat berhasil?")
		}
		if !bytes.Contains(stderr.Bytes(), []byte("max-lock")) {
			t.Fatalf("ditolak karena alasan lain: %s", stderr.Bytes())
		}
		t.Logf("ditolak cepat: %s", bytes.TrimSpace(stderr.Bytes()))
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("CELAH: dec mulai menghitung 2^42 kuadrat (~150 hari) tanpa peringatan atau konfirmasi")
	}
}
