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

// Biner tes ini juga berperan sebagai biner xueue: dengan XUEUE_CLI=1 ia langsung menjalankan main().
func TestMain(m *testing.M) {
	if os.Getenv("XUEUE_CLI") == "1" {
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
	// XUEUE_EXEC: emulator untuk proses anak saat uji lintas arsitektur, mis.
	//   XUEUE_EXEC=qemu-s390x GOARCH=s390x go test -exec qemu-s390x ./...
	// (go test -exec hanya membungkus proses utama, bukan proses yang dijalankan tes ini)
	name, full := os.Args[0], args
	if emu := os.Getenv("XUEUE_EXEC"); emu != "" {
		name, full = emu, append([]string{os.Args[0]}, args...)
	}
	cmd := exec.Command(name, full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XUEUE_CLI=1")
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
	mustOK(t, run(t, d, nil, "verify", "-pub", "pk", "-sig", "m.xuesig", "m"))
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
	if _, err := os.Stat(filepath.Join(d, "-.xuesig")); err == nil {
		t.Fatal("tidak boleh membuat file -.xuesig")
	}
	// habiskan kunci: lock harus tetap dilepas walau keluar lewat fatal
	mustOK(t, run(t, d, nil, "sign", "-priv", "sk", "-o", "s3", "m"))
	mustOK(t, run(t, d, nil, "sign", "-priv", "sk", "-o", "s4", "m"))
	if r := run(t, d, nil, "sign", "-priv", "sk", "-o", "s5", "m"); r.code != 1 || !strings.Contains(r.stderr, "habis") {
		t.Fatalf("kunci habis tidak terdeteksi: %+v", r)
	}
	noStrays(t, d)
}

// Banyak proses "xueue sign" bersamaan pada satu kunci: tiap tanda tangan yang berhasil harus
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

func TestCLIStream(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "keygen", "-o", "k"))
	data := bytes.Repeat([]byte("data rahasia "), 30000) // ~390 KB, beberapa potongan
	os.WriteFile(filepath.Join(d, "p"), data, 0o644)
	ad := []string{"-ad", "v3", "-ad", "nama:elvan", "-ad", "tujuan:arsip"}
	for _, lv := range []string{"1", "3", "5"} {
		args := append([]string{"enc", "-k", "k", "-level", lv}, ad...)
		mustOK(t, run(t, d, nil, append(args, "p", "c"+lv)...))
		c, _ := os.ReadFile(filepath.Join(d, "c"+lv))
		if string(c[:4]) != "XUE1" || c[5] != lv[0]-'0' {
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
	// file asli dari NOL versi lama (testdata/legacy) tetap terbuka lewat mode kompatibel
	leg, _ := filepath.Abs("../../testdata/legacy")
	leg += string(filepath.Separator)
	for _, c := range [][]string{
		{"nol1.enc", "-ad", "v1"},
		{"nol2.enc", "-ad", "lama"},
		{"nol3.enc", "-ad", "v3", "-ad", "nama:elvan"},
	} {
		args := append([]string{"dec", "-k", leg + "key.bin"}, c[1:]...)
		r := mustOK(t, run(t, d, nil, append(args, leg+c[0], "-")...))
		if !strings.Contains(r.stderr, "mode kompatibel") || len(r.stdout) == 0 {
			t.Fatalf("%s: tidak dibuka lewat mode kompatibel: %+v", c[0], r)
		}
	}
	if r := run(t, d, nil, "dec", "-k", leg+"key.bin", "-ad", "a", "-ad", "b", leg+"nol2.enc", "x"); r.code != 1 {
		t.Fatal("NOL2 dengan dua -ad harus ditolak")
	}
	if r := run(t, d, nil, "dec", "-k", leg+"key.bin", "-ad", "lama", "-min-level", "2", leg+"nol2.enc", "x"); r.code != 1 || !strings.Contains(r.stderr, "level") {
		t.Fatalf("-min-level harus menolak NOL2 (tanpa pivot): %+v", r)
	}
	if r := run(t, d, nil, "dec", "-k", "k2", "-ad", "v3", "c3", "x"); strings.Count(r.stderr, "xueue:") != 1 {
		t.Fatalf("awalan galat dobel: %q", r.stderr)
	}
	if r := run(t, d, nil, "enc", "-k", "k", "-format", "2", "p", "x"); r.code == 0 {
		t.Fatal("opsi -format sudah dihapus; enkripsi selalu XUE1")
	}
	// pipa stdin/stdout
	r := mustOK(t, run(t, d, data, append([]string{"enc", "-k", "k"}, append(ad, "-", "-")...)...))
	r2 := mustOK(t, run(t, d, []byte(r.stdout), append([]string{"dec", "-k", "k"}, append(ad, "-", "-")...)...))
	if r2.stdout != string(data) {
		t.Fatal("pipa XUE1 gagal")
	}
	// hash -tree berbeda dari hash biasa, dan stabil
	h1 := mustOK(t, run(t, d, nil, "hash", "-tree", "p")).stdout
	h2 := mustOK(t, run(t, d, nil, "hash", "-tree", "p")).stdout
	h3 := mustOK(t, run(t, d, nil, "hash", "p")).stdout
	if h1 != h2 || h1 == h3 {
		t.Fatal("hash -tree tidak stabil atau sama dengan XUE-H")
	}
	noStrays(t, d)
}

func TestCLIPasswordAndRecipients(t *testing.T) {
	d := t.TempDir()
	data := bytes.Repeat([]byte("berkas untuk dibagi "), 20000)
	os.WriteFile(filepath.Join(d, "p"), data, 0o644)
	os.WriteFile(filepath.Join(d, "pw"), []byte("kata sandi rahasia\n"), 0o600)
	os.WriteFile(filepath.Join(d, "pw2"), []byte("kata sandi lain\n"), 0o600)
	// password: -mem kecil supaya tes cepat
	mustOK(t, run(t, d, nil, "enc", "-p", "-pass-file", "pw", "-mem", "1", "-passes", "1", "-ad", "v1", "p", "c"))
	c, _ := os.ReadFile(filepath.Join(d, "c"))
	if string(c[:4]) != "XPW1" {
		t.Fatal("bukan XPW1")
	}
	mustOK(t, run(t, d, nil, "dec", "-pass-file", "pw", "-ad", "v1", "c", "o"))
	if got, _ := os.ReadFile(filepath.Join(d, "o")); !bytes.Equal(got, data) {
		t.Fatal("round-trip password gagal")
	}
	if r := run(t, d, nil, "dec", "-pass-file", "pw2", "-ad", "v1", "c", "x"); r.code != 1 || !strings.Contains(r.stderr, "password salah") {
		t.Fatalf("password salah: %+v", r)
	}
	if r := run(t, d, nil, "dec", "-pass-file", "pw", "-ad", "v1", "-max-mem", "1", "c", "x"); r.code != 0 {
		t.Fatalf("-max-mem 1 MiB harus menerima file 1 MiB: %+v", r)
	}
	mustOK(t, run(t, d, nil, "enc", "-p", "-pass-file", "pw", "-mem", "4", "-passes", "1", "p", "c4"))
	if r := run(t, d, nil, "dec", "-pass-file", "pw", "-max-mem", "2", "c4", "x"); r.code != 1 || !strings.Contains(r.stderr, "memori") {
		t.Fatalf("-max-mem harus menolak file 4 MiB: %+v", r)
	}
	// password lewat variabel lingkungan, dan argumen yang tidak valid
	cmd := exec.Command(os.Args[0], "dec", "-ad", "v1", "c", "o2")
	cmd.Dir = d
	cmd.Env = append(os.Environ(), "XUEUE_CLI=1", "XUEUE_PASS=kata sandi rahasia")
	if emu := os.Getenv("XUEUE_EXEC"); emu != "" {
		cmd = exec.Command(emu, append([]string{os.Args[0]}, cmd.Args[1:]...)...)
		cmd.Dir = d
		cmd.Env = append(os.Environ(), "XUEUE_CLI=1", "XUEUE_PASS=kata sandi rahasia")
	}
	if err := cmd.Run(); err != nil {
		t.Fatalf("XUEUE_PASS: %v", err)
	}
	if r := run(t, d, nil, "enc", "-p", "-pass-file", "pw", "-mem", "3", "p", "x"); r.code != 1 {
		t.Fatal("-mem bukan pangkat 2 diterima")
	}
	if r := run(t, d, nil, "enc", "-p", "-k", "pw", "p", "x"); r.code != 1 {
		t.Fatal("dua mode sekaligus diterima")
	}

	// kunci publik: dua penerima, satu bukan penerima
	for _, n := range []string{"a", "b", "c"} {
		mustOK(t, run(t, d, nil, "pk-keygen", "-priv", n+".xsk", "-pub", n+".xpk"))
	}
	if r := run(t, d, nil, "pk-keygen", "-priv", "a.xsk", "-pub", "z.xpk"); r.code != 1 {
		t.Fatal("pk-keygen menimpa kunci")
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(d, "a.xsk")); st.Mode().Perm() != 0o600 {
			t.Fatal("kunci privat penerima harus 0600")
		}
	}
	mustOK(t, run(t, d, nil, "enc", "-to", "a.xpk", "-to", "b.xpk", "-ad", "tim", "p", "r"))
	for _, n := range []string{"a", "b"} {
		mustOK(t, run(t, d, nil, "dec", "-sk", n+".xsk", "-ad", "tim", "r", "o"+n))
		if got, _ := os.ReadFile(filepath.Join(d, "o"+n)); !bytes.Equal(got, data) {
			t.Fatalf("penerima %s gagal", n)
		}
	}
	if r := run(t, d, nil, "dec", "-sk", "c.xsk", "-ad", "tim", "r", "x"); r.code != 1 || !strings.Contains(r.stderr, "tidak ditujukan") {
		t.Fatalf("bukan penerima: %+v", r)
	}
	if r := run(t, d, nil, "dec", "-k", "a.xsk", "r", "x"); r.code != 1 {
		t.Fatal("XRC1 tanpa -sk diterima")
	}
	noStrays(t, d)
}

func TestCLISecure(t *testing.T) {
	d := t.TempDir()
	mustOK(t, run(t, d, nil, "keygen", "-o", "k"))
	data := bytes.Repeat([]byte("dokumen sangat rahasia "), 9000)
	os.WriteFile(filepath.Join(d, "p"), data, 0o644)
	os.WriteFile(filepath.Join(d, "pw"), []byte("sandi kuat sekali\n"), 0o600)
	roundTrip := func(name string, encArgs, decArgs []string) []byte {
		t.Helper()
		mustOK(t, run(t, d, nil, append(append([]string{"enc"}, encArgs...), "p", name)...))
		mustOK(t, run(t, d, nil, append(append([]string{"dec"}, decArgs...), name, name+".out")...))
		if got, _ := os.ReadFile(filepath.Join(d, name+".out")); !bytes.Equal(got, data) {
			t.Fatalf("%s: round-trip gagal", name)
		}
		c, _ := os.ReadFile(filepath.Join(d, name))
		return c
	}
	c := roundTrip("s4", []string{"-secure", "-k", "k", "-ad", "v2"}, []string{"-k", "k", "-ad", "v2"})
	if string(c[:4]) != "XUE2" || c[5] != 4 {
		t.Fatal("-secure harus XUE2 level 4")
	}
	c = roundTrip("s6", []string{"-level", "6", "-k", "k"}, []string{"-k", "k"})
	if string(c[:4]) != "XUE2" || c[5] != 6 || c[7]&1 == 0 {
		t.Fatal("-level 6 harus XUE2 level 6 dengan padding")
	}
	roundTrip("pad", []string{"-pad", "-k", "k"}, []string{"-k", "k"})
	c = roundTrip("st", []string{"-stealth", "-k", "k", "-ad", "x"}, []string{"-stealth", "-k", "k", "-ad", "x"})
	if bytes.Contains(c[:200], []byte("XUE")) {
		t.Fatal("file siluman punya penanda")
	}
	if r := run(t, d, nil, "dec", "-k", "k", "-ad", "x", "st", "x"); r.code != 1 || !strings.Contains(r.stderr, "-stealth") {
		t.Fatalf("dec file siluman tanpa -stealth harus menyarankan -stealth: %+v", r)
	}
	mustOK(t, run(t, d, nil, "keygen", "-o", "k2"))
	if r := run(t, d, nil, "dec", "-stealth", "-k", "k2", "-ad", "x", "st", "x"); r.code != 1 || !strings.Contains(r.stderr, "key salah") {
		t.Fatalf("siluman key salah: %+v", r)
	}
	// password: biasa dan siluman (siluman butuh -mem/-passes yang sama)
	roundTrip("cpw", []string{"-secure", "-p", "-pass-file", "pw", "-mem", "1", "-passes", "1"}, []string{"-pass-file", "pw"})
	roundTrip("cpws", []string{"-stealth", "-p", "-pass-file", "pw", "-mem", "1", "-passes", "1"},
		[]string{"-stealth", "-pass-file", "pw", "-mem", "1", "-passes", "1"})
	if r := run(t, d, nil, "dec", "-stealth", "-pass-file", "pw", "-mem", "2", "-passes", "1", "cpws", "x"); r.code != 1 || !strings.Contains(r.stderr, "password salah") {
		t.Fatalf("siluman password dengan -mem beda: %+v", r)
	}
	// kunci publik versi aman; siluman ditolak
	mustOK(t, run(t, d, nil, "pk-keygen", "-priv", "a.xsk", "-pub", "a.xpk"))
	c = roundTrip("rc2", []string{"-secure", "-level", "6", "-to", "a.xpk"}, []string{"-sk", "a.xsk"})
	if string(c[:4]) != "XRC2" {
		t.Fatal("harus XRC2")
	}
	if r := run(t, d, nil, "enc", "-stealth", "-to", "a.xpk", "p", "x"); r.code != 1 || !strings.Contains(r.stderr, "siluman tidak tersedia") {
		t.Fatalf("siluman + kunci publik harus ditolak: %+v", r)
	}
	if r := run(t, d, nil, "enc", "-secure", "-level", "7", "-k", "k", "p", "x"); r.code != 1 {
		t.Fatal("level 7 diterima")
	}
	noStrays(t, d)
}

func TestCLIDoctor(t *testing.T) {
	r := run(t, t.TempDir(), nil, "doctor")
	if r.code != 0 || !strings.Contains(r.stdout, "peringatan") || !strings.Contains(r.stdout, "runtime/secret") {
		t.Fatalf("doctor gagal: kode %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func cliCmd(dir string, args ...string) *exec.Cmd {
	name, full := os.Args[0], args
	if emu := os.Getenv("XUEUE_EXEC"); emu != "" {
		name, full = emu, append([]string{os.Args[0]}, args...)
	}
	cmd := exec.Command(name, full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XUEUE_CLI=1")
	return cmd
}

func TestCLIServeConnect(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"srv", "cli", "lain"} {
		if r := run(t, dir, nil, "pk-keygen", "-priv", n+".xsk", "-pub", n+".xpk"); r.code != 0 {
			t.Fatal(r.stderr)
		}
	}
	srvData := bytes.Repeat([]byte("dari server "), 50000)
	cliData := bytes.Repeat([]byte("dari klien "), 70000)
	srv := cliCmd(dir, "serve", "-sk", "srv.xsk", "-listen", "127.0.0.1:0", "-allow", "cli.xpk")
	srv.Stdin = bytes.NewReader(srvData)
	var srvOut bytes.Buffer
	srv.Stdout = &srvOut
	errPipe, _ := srv.StderrPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	// baris pertama stderr: "xueue: mendengarkan di 127.0.0.1:PORT, sidik jari server ..."
	line := make([]byte, 0, 200)
	b := make([]byte, 1)
	for !bytes.HasSuffix(line, []byte("\n")) {
		if _, err := errPipe.Read(b); err != nil {
			t.Fatal("serve tidak mulai:", string(line))
		}
		line = append(line, b[0])
	}
	f := strings.Fields(string(line))
	addr := strings.TrimSuffix(f[3], ",")
	go func() { var sink bytes.Buffer; sink.ReadFrom(errPipe) }()
	if r := run(t, dir, []byte("x"), "connect", "-pub", "lain.xpk", addr); r.code == 0 {
		t.Fatal("kunci server salah diterima")
	}
	if r := run(t, dir, []byte("x"), "connect", "-pub", "srv.xpk", "-sk", "lain.xsk", addr); r.code == 0 {
		t.Fatal("klien tidak terdaftar diterima")
	}
	r := run(t, dir, cliData, "connect", "-pub", "srv.xpk", "-sk", "cli.xsk", "-level", "4", addr)
	if r.code != 0 || r.stdout != string(srvData) {
		t.Fatalf("connect: kode %d, %d byte\n%s", r.code, len(r.stdout), r.stderr)
	}
	if err := srv.Wait(); err != nil {
		t.Fatal("serve:", err)
	}
	if !bytes.Equal(srvOut.Bytes(), cliData) {
		t.Fatalf("server menerima %d dari %d byte", srvOut.Len(), len(cliData))
	}
}

func TestCLIStd(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("data XUE3 "), 40000)
	os.WriteFile(filepath.Join(dir, "in"), data, 0o600)
	os.WriteFile(filepath.Join(dir, "pw"), []byte("sandi\n"), 0o600)
	if r := run(t, dir, nil, "keygen", "-o", "k"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := run(t, dir, nil, "pk-keygen", "-priv", "a.xsk", "-pub", "a.xpk"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	cases := [][2][]string{
		{{"enc", "-std", "-k", "k", "-ad", "x", "in", "o1"}, {"dec", "-k", "k", "-ad", "x", "o1", "p1"}},
		{{"enc", "-std", "-xue", "-pad", "-p", "-pass-file", "pw", "-argon-mem", "8", "in", "o2"}, {"dec", "-pass-file", "pw", "o2", "p2"}},
		{{"enc", "-std", "-level", "6", "-to", "a.xpk", "in", "o3"}, {"dec", "-sk", "a.xsk", "o3", "p3"}},
	}
	for i, c := range cases {
		if r := run(t, dir, nil, c[0]...); r.code != 0 {
			t.Fatalf("enc %d: %s", i, r.stderr)
		}
		if r := run(t, dir, nil, c[1]...); r.code != 0 {
			t.Fatalf("dec %d: %s", i, r.stderr)
		}
		got, _ := os.ReadFile(filepath.Join(dir, c[1][len(c[1])-1]))
		if !bytes.Equal(got, data) {
			t.Fatalf("kasus %d: isi berbeda", i)
		}
	}
	if r := run(t, dir, nil, "dec", "-k", "k", "o1", "salah"); r.code == 0 {
		t.Fatal("AD hilang tetapi dekripsi berhasil")
	}
}

func TestCLIRareFormats(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("isi rahasia "), 30000)
	decoy := bytes.Repeat([]byte("daftar belanja "), 25000)
	os.WriteFile(filepath.Join(dir, "in"), data, 0o600)
	os.WriteFile(filepath.Join(dir, "decoy"), decoy, 0o600)
	os.WriteFile(filepath.Join(dir, "pw1"), []byte("sandi-asli\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "pw2"), []byte("sandi-umpan\n"), 0o600)
	for _, n := range []string{"a", "b", "c", "z"} {
		if r := run(t, dir, nil, "pk-keygen", "-priv", n+".xsk", "-pub", n+".xpk"); r.code != 0 {
			t.Fatal(r.stderr)
		}
	}
	check := func(name string, want []byte) {
		t.Helper()
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: isi berbeda", name)
		}
	}
	mustOK := func(args ...string) {
		t.Helper()
		if r := run(t, dir, nil, args...); r.code != 0 {
			t.Fatalf("%v: %s", args, r.stderr)
		}
	}
	// XTH1: 2 dari 3; c menggabungkan bagian a dengan bagiannya sendiri
	mustOK("enc", "-threshold", "2", "-to", "a.xpk", "-to", "b.xpk", "-to", "c.xpk", "in", "f.xth")
	if r := run(t, dir, nil, "dec", "-sk", "c.xsk", "f.xth", "x1"); r.code == 0 {
		t.Fatal("satu pemegang membuka file ambang 2")
	}
	mustOK("share", "-sk", "a.xsk", "-to", "c.xpk", "f.xth", "a.xsh")
	if r := run(t, dir, nil, "dec", "-sk", "z.xsk", "-share", "a.xsh", "f.xth", "x2"); r.code == 0 {
		t.Fatal("bagian terbaca oleh bukan penggabung")
	}
	mustOK("dec", "-sk", "c.xsk", "-share", "a.xsh", "f.xth", "p1")
	check("p1", data)
	// XTL1
	mustOK("enc", "-lock-t", "30000", "in", "f.xtl")
	mustOK("dec", "-state", "st", "f.xtl", "p2")
	check("p2", data)
	// XDN1: dua isi
	mustOK("enc", "-deniable", "-decoy", "decoy", "-pass-file", "pw1", "-decoy-pass-file", "pw2", "in", "f.dn")
	mustOK("dec", "-deniable", "-pass-file", "pw1", "f.dn", "p3")
	check("p3", data)
	mustOK("dec", "-deniable", "-pass-file", "pw2", "f.dn", "p4")
	check("p4", decoy)
	if r := run(t, dir, nil, "dec", "f.dn", "x3"); r.code == 0 || !strings.Contains(r.stderr, "deniable") {
		t.Fatal("XDN1 harus tidak dikenali tanpa -deniable:", r.stderr)
	}
}
