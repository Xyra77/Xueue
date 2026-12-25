package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Biner tes ini juga berperan sebagai biner nol: dengan NOL_CLI=1 ia langsung menjalankan main().
func TestMain(m *testing.M) {
	if os.Getenv("NOL_CLI") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type res struct {
	code           int
	stdout, stderr string
}

func run(t *testing.T, dir string, stdin []byte, args ...string) res {
	t.Helper()
	// NOL_EXEC: emulator untuk proses anak saat uji lintas arsitektur, mis.
	//   NOL_EXEC=qemu-s390x GOARCH=s390x go test -exec qemu-s390x ./...
	// (go test -exec hanya membungkus proses utama, bukan proses yang dijalankan tes ini)
	name, full := os.Args[0], args
	if emu := os.Getenv("NOL_EXEC"); emu != "" {
		name, full = emu, append([]string{os.Args[0]}, args...)
	}
	cmd := exec.Command(name, full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "NOL_CLI=1")
	cmd.Stdin = bytes.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code := 0
	if x, ok := err.(*exec.ExitError); ok {
		code = x.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return res{code, o.String(), e.String()}
}

func mustOK(t *testing.T, r res) res {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("kode %d: %s", r.code, r.stderr)
	}
	return r
}

func noStrays(t *testing.T, dir string) {
	t.Helper()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp") || strings.HasSuffix(e.Name(), ".lock") {
			t.Fatalf("file sisa tertinggal: %s", e.Name())
		}
	}
}

func TestCLIRefuseOverwriteKeys(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "keygen", "-o", "k"))
	old, _ := os.ReadFile(filepath.Join(d, "k"))
	if r := run(t, d, nil, "keygen", "-o", "k"); r.code != 1 || !strings.Contains(r.stderr, "sudah ada") {
		t.Fatalf("keygen menimpa key: %+v", r)
	}
	if now, _ := os.ReadFile(filepath.Join(d, "k")); !bytes.Equal(old, now) {
		t.Fatal("key berubah")
	}
	mustOK(t, run(t, d, nil, "keygen", "-force", "-o", "k"))
	if now, _ := os.ReadFile(filepath.Join(d, "k")); bytes.Equal(old, now) {
		t.Fatal("-force tidak menimpa")
	}
	mustOK(t, run(t, d, nil, "sig-keygen", "-height", "2", "-priv", "sk", "-pub", "pk"))
	oldSK, _ := os.ReadFile(filepath.Join(d, "sk"))
	if r := run(t, d, nil, "sig-keygen", "-height", "2", "-priv", "sk", "-pub", "pk2"); r.code != 1 {
		t.Fatal("sig-keygen menimpa kunci privat")
	}
	if _, err := os.Stat(filepath.Join(d, "pk2")); err == nil {
		t.Fatal("pk2 tidak boleh dibuat bila sk ditolak")
	}
	if now, _ := os.ReadFile(filepath.Join(d, "sk")); !bytes.Equal(oldSK, now) {
		t.Fatal("kunci privat berubah")
	}
	noStrays(t, d)
}

func TestCLISignLockStateAndPerms(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "sig-keygen", "-height", "2", "-priv", "sk", "-pub", "pk"))
	os.WriteFile(filepath.Join(d, "m"), []byte("pesan"), 0o644)
	// file .tmp sisa lama dengan izin longgar tidak boleh memengaruhi izin kunci privat
	os.WriteFile(filepath.Join(d, "sk.tmp"), []byte("sampah"), 0o666)
	os.Chmod(filepath.Join(d, "sk.tmp"), 0o666)
	mustOK(t, run(t, d, nil, "sign", "-priv", "sk", "m"))
	mustOK(t, run(t, d, nil, "verify", "-pub", "pk", "-sig", "m.nolsig", "m"))
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(d, "sk")); st.Mode().Perm() != 0o600 {
			t.Fatalf("izin kunci privat %v, harus 0600", st.Mode().Perm())
		}
	}
	os.Remove(filepath.Join(d, "sk.tmp"))

	// lock ada => sign menolak dan state tidak berubah
	before, _ := os.ReadFile(filepath.Join(d, "sk"))
	os.WriteFile(filepath.Join(d, "sk.lock"), nil, 0o600)
	if r := run(t, d, nil, "sign", "-priv", "sk", "m"); r.code != 1 || !strings.Contains(r.stderr, "sk.lock") {
		t.Fatalf("sign jalan padahal lock ada: %+v", r)
	}
	if after, _ := os.ReadFile(filepath.Join(d, "sk")); !bytes.Equal(before, after) {
		t.Fatal("state berubah walau lock ada")
	}
	os.Remove(filepath.Join(d, "sk.lock"))

	// stdin => tanda tangan ke stdout
	r := mustOK(t, run(t, d, []byte("dari stdin"), "sign", "-priv", "sk", "-"))
	os.WriteFile(filepath.Join(d, "s2"), []byte(r.stdout), 0o644)
	os.WriteFile(filepath.Join(d, "m2"), []byte("dari stdin"), 0o644)
	mustOK(t, run(t, d, nil, "verify", "-pub", "pk", "-sig", "s2", "m2"))
	if _, err := os.Stat(filepath.Join(d, "-.nolsig")); err == nil {
		t.Fatal("tidak boleh membuat file -.nolsig")
	}
	// habiskan kunci: lock harus tetap dilepas walau keluar lewat fatal
	mustOK(t, run(t, d, nil, "sign", "-priv", "sk", "-o", "s3", "m"))
	mustOK(t, run(t, d, nil, "sign", "-priv", "sk", "-o", "s4", "m"))
	if r := run(t, d, nil, "sign", "-priv", "sk", "-o", "s5", "m"); r.code != 1 || !strings.Contains(r.stderr, "habis") {
		t.Fatalf("kunci habis tidak terdeteksi: %+v", r)
	}
	noStrays(t, d)
}

// Banyak proses "nol sign" bersamaan pada satu kunci: tiap tanda tangan yang berhasil harus
// memakai indeks berbeda; yang kalah rebutan lock harus gagal tanpa menulis apa pun.
func TestCLIConcurrentSignProcesses(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "sig-keygen", "-height", "4", "-priv", "sk", "-pub", "pk"))
	os.WriteFile(filepath.Join(d, "m"), []byte("pesan"), 0o644)
	const n = 12
	var wg sync.WaitGroup
	results := make([]res, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = run(t, d, nil, "sign", "-priv", "sk", "-o", "sig"+string(rune('a'+i)), "m")
		}(i)
	}
	wg.Wait()
	seen := map[uint32]bool{}
	okCount := 0
	for i, r := range results {
		p := filepath.Join(d, "sig"+string(rune('a'+i)))
		if r.code != 0 {
			if !strings.Contains(r.stderr, ".lock") {
				t.Fatalf("gagal bukan karena lock: %s", r.stderr)
			}
			if _, err := os.Stat(p); err == nil {
				t.Fatal("proses yang gagal menulis tanda tangan")
			}
			continue
		}
		okCount++
		sig, _ := os.ReadFile(p)
		idx := binary.LittleEndian.Uint32(sig)
		if seen[idx] {
			t.Fatalf("indeks %d dipakai dua kali", idx)
		}
		seen[idx] = true
		mustOK(t, run(t, d, nil, "verify", "-pub", "pk", "-sig", p, "m"))
	}
	if okCount == 0 {
		t.Fatal("tidak ada yang berhasil")
	}
	// state di disk harus sama dengan jumlah tanda tangan yang keluar
	sk, _ := os.ReadFile(filepath.Join(d, "sk"))
	if got := binary.LittleEndian.Uint32(sk[6:10]); got != uint32(okCount) {
		t.Fatalf("indeks di disk %d, tanda tangan keluar %d", got, okCount)
	}
	noStrays(t, d)
}

func TestCLIDecryptFailureLeavesNothing(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "keygen", "-o", "k"))
	os.WriteFile(filepath.Join(d, "p"), bytes.Repeat([]byte("x"), 200000), 0o644)
	mustOK(t, run(t, d, nil, "enc", "-k", "k", "p", "c"))
	c, _ := os.ReadFile(filepath.Join(d, "c"))
	os.WriteFile(filepath.Join(d, "c"), c[:len(c)-1], 0o644)
	if r := run(t, d, nil, "dec", "-k", "k", "c", "out"); r.code != 1 {
		t.Fatal("ciphertext terpotong diterima")
	}
	if _, err := os.Stat(filepath.Join(d, "out")); err == nil {
		t.Fatal("file keluaran dibuat walau gagal")
	}
	if r := run(t, d, nil, "enc", "-k", "k", "p", "p"); r.code != 1 {
		t.Fatal("enc ke file yang sama dengan masukan harus ditolak")
	}
	noStrays(t, d)
}

func TestCLINOL3(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "keygen", "-o", "k"))
	data := bytes.Repeat([]byte("data rahasia "), 30000) // ~390 KB, beberapa potongan
	os.WriteFile(filepath.Join(d, "p"), data, 0o644)
	ad := []string{"-ad", "v3", "-ad", "nama:elvan", "-ad", "tujuan:arsip"}
	for _, lv := range []string{"1", "3", "5"} {
		args := append([]string{"enc", "-k", "k", "-level", lv}, ad...)
		mustOK(t, run(t, d, nil, append(args, "p", "c"+lv)...))
		c, _ := os.ReadFile(filepath.Join(d, "c"+lv))
		if string(c[:4]) != "NOL3" || c[5] != lv[0]-'0' {
			t.Fatalf("level %s: header salah", lv)
		}
		for _, j := range []string{"1", "4"} {
			args := append([]string{"dec", "-k", "k", "-j", j}, ad...)
			mustOK(t, run(t, d, nil, append(args, "c"+lv, "o")...))
			if got, _ := os.ReadFile(filepath.Join(d, "o")); !bytes.Equal(got, data) {
				t.Fatalf("level %s -j %s: round-trip gagal", lv, j)
			}
		}
	}
	// AD digeser / kurang / tanpa AD: ditolak, tidak ada file
	for _, bad := range [][]string{
		{"-ad", "v3nama:elvan", "-ad", "tujuan:arsip"},
		{"-ad", "v3", "-ad", "nama:elvan"},
		{},
	} {
		os.Remove(filepath.Join(d, "x"))
		args := append(append([]string{"dec", "-k", "k"}, bad...), "c3", "x")
		if r := run(t, d, nil, args...); r.code != 1 {
			t.Fatalf("AD salah %v diterima", bad)
		}
		if _, err := os.Stat(filepath.Join(d, "x")); err == nil {
			t.Fatal("file keluaran dibuat walau AD salah")
		}
	}
	// key salah: ditolak lewat commitment dengan pesan yang jelas
	mustOK(t, run(t, d, nil, "keygen", "-o", "k2"))
	if r := run(t, d, nil, append(append([]string{"dec", "-k", "k2"}, ad...), "c3", "x")...); r.code != 1 || !strings.Contains(r.stderr, "key salah") {
		t.Fatalf("key salah: %+v", r)
	}
	// min-level
	if r := run(t, d, nil, append(append([]string{"dec", "-k", "k", "-min-level", "4"}, ad...), "c3", "x")...); r.code != 1 || !strings.Contains(r.stderr, "level") {
		t.Fatalf("min-level tidak menolak: %+v", r)
	}
	if r := run(t, d, nil, "enc", "-k", "k", "-level", "9", "p", "x"); r.code != 1 {
		t.Fatal("level 9 diterima")
	}
	// format lama tetap bisa dibuat dan dibuka; lebih dari satu -ad ditolak untuk format lama
	mustOK(t, run(t, d, nil, "enc", "-k", "k", "-format", "2", "-ad", "lama", "p", "c2"))
	mustOK(t, run(t, d, nil, "dec", "-k", "k", "-ad", "lama", "c2", "o2"))
	if got, _ := os.ReadFile(filepath.Join(d, "o2")); !bytes.Equal(got, data) {
		t.Fatal("NOL2 round-trip gagal")
	}
	if r := run(t, d, nil, "dec", "-k", "k", "-ad", "a", "-ad", "b", "c2", "x"); r.code != 1 {
		t.Fatal("NOL2 dengan dua -ad harus ditolak")
	}
	// pipa stdin/stdout
	r := mustOK(t, run(t, d, data, append([]string{"enc", "-k", "k"}, append(ad, "-", "-")...)...))
	r2 := mustOK(t, run(t, d, []byte(r.stdout), append([]string{"dec", "-k", "k"}, append(ad, "-", "-")...)...))
	if r2.stdout != string(data) {
		t.Fatal("pipa NOL3 gagal")
	}
	// hash -tree berbeda dari hash biasa, dan stabil
	h1 := mustOK(t, run(t, d, nil, "hash", "-tree", "p")).stdout
	h2 := mustOK(t, run(t, d, nil, "hash", "-tree", "p")).stdout
	h3 := mustOK(t, run(t, d, nil, "hash", "p")).stdout
	if h1 != h2 || h1 == h3 {
		t.Fatal("hash -tree tidak stabil atau sama dengan NOL-H")
	}
	noStrays(t, d)
}
