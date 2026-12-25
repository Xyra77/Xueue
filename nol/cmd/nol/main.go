// nol: CLI untuk NOL (hash, enkripsi AEAD, tanda tangan hash-based). EKSPERIMENTAL, jangan dipakai
// untuk melindungi data nyata. Kode Go murni, hanya pustaka standar.
package main

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Xyra77/Xueue/nol"
)

const usage = `nol (EKSPERIMENTAL, belum pernah direview pihak lain)

  nol hash [-size 48] [-tree] [file ...]    hash NOL-H (stdin bila tanpa file atau "-"); -tree: NOL-TH paralel
  nol keygen [-o file] [-force]             key AEAD 32 byte acak (hex ke stdout, atau biner 0600 ke file)
  nol enc -k keyfile [-ad teks]... [-level 3] [-j n] in out
                                            enkripsi NOL3: paralel, pivot kunci bertingkat (level 1..5), key
                                            commitment, AD banyak bagian (-ad diulang). -format 2: format lama
  nol dec -k keyfile [-ad teks]... [-min-level n] in out
                                            dekripsi NOL3/NOL2/NOL1 (otomatis); gagal => kode keluar 1,
                                            file tujuan tidak dibuat (ke stdout: keluaran tidak lengkap, buang)
  nol mac -k keyfile [-size 32] [file ...]  MAC NOL-MAC (sponge berkunci; key sama formatnya dengan keygen)
  nol xof [-n 64] [-raw] [file]             NOL-XOF: n byte keluaran dari isi file/stdin (-raw: byte mentah)
  nol sig-keygen [-height 10] [-force] -priv sk -pub pk   kunci NOL-SIG (BERSTATUS, tiap indeks sekali pakai)
  nol sign -priv sk [-o sig] file           tanda tangan; kunci di-lock, state disimpan (fsync) SEBELUM tanda tangan ditulis
  nol verify -pub pk -sig sig file          kode keluar 0 = sah, 1 = tidak sah
  nol selftest                              cek cepat kebenaran terhadap vektor referensi Python

"-" berarti stdin/stdout. enc/dec memakai memori tetap berapa pun ukuran file.
`

// cleanups dijalankan oleh fatal sebelum keluar (os.Exit melewati defer), mis. melepas lock kunci.
var cleanups []func()

func fatal(format string, a ...any) {
	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
	fmt.Fprintf(os.Stderr, "nol: "+format+"\n", a...)
	os.Exit(1)
}

func readAll(path string) []byte {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		fatal("%v", err)
	}
	return b
}

// writeFileAtomic menulis data ke file sementara bernama acak di direktori yang sama (izin perm sejak
// dibuat), fsync, rename ke path, lalu fsync direktorinya supaya rename itu sendiri tahan crash.
// Bila gagal di tengah, path tidak berubah.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return withOutput(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// refuseOverwrite menghentikan program bila path sudah ada (kecuali force), supaya kunci lama
// tidak hilang tanpa sengaja.
func refuseOverwrite(force bool, paths ...string) {
	if force {
		return
	}
	for _, p := range paths {
		if p == "-" {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			fatal("%s sudah ada; tidak ditimpa (pakai -force bila memang mau menimpa, kunci lama akan hilang)", p)
		}
	}
}

func writeAll(path string, data []byte, perm os.FileMode) {
	if path == "-" {
		os.Stdout.Write(data)
		return
	}
	if err := writeFileAtomic(path, data, perm); err != nil {
		fatal("%v", err)
	}
}

func loadKey(path string) []byte {
	b := readAll(path)
	if len(b) == nol.KeySize {
		return b
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != nol.KeySize {
		fatal("file key harus 32 byte biner atau 64 karakter hex")
	}
	return k
}

var magic = []byte("NOL1")

func cmdHash(args []string) {
	fs := flag.NewFlagSet("hash", flag.ExitOnError)
	size := fs.Int("size", nol.DefaultHashSize, "panjang digest (byte, 1..255)")
	tree := fs.Bool("tree", false, "NOL-TH: hash pohon paralel (cepat untuk file besar; hasil BERBEDA dari NOL-H)")
	fs.Parse(args)
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		newH := nol.NewHash
		if *tree {
			newH = nol.NewTreeHash
		}
		h, err := newH(*size)
		if err != nil {
			fatal("%v", err)
		}
		r, err := openInput(name)
		if err != nil {
			fatal("%v", err)
		}
		_, err = io.Copy(h, r)
		r.Close()
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("%x  %s\n", h.Sum(nil), name)
	}
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "", "tulis key biner ke file (izin 0600); kosong = cetak hex")
	force := fs.Bool("force", false, "boleh menimpa file key yang sudah ada")
	fs.Parse(args)
	refuseOverwrite(*force, *out)
	k := make([]byte, nol.KeySize)
	if _, err := rand.Read(k); err != nil {
		fatal("%v", err)
	}
	if *out == "" {
		fmt.Println(hex.EncodeToString(k))
		return
	}
	writeAll(*out, k, 0o600)
}

// adFlag: -ad boleh diulang; tiap -ad menjadi satu bagian AD (NOL3).
type adFlag struct{ parts []string }

func (f *adFlag) String() string     { return strings.Join(f.parts, ",") }
func (f *adFlag) Set(v string) error { f.parts = append(f.parts, v); return nil }

func (f *adFlag) bytes() [][]byte {
	out := make([][]byte, len(f.parts))
	for i, p := range f.parts {
		out[i] = []byte(p)
	}
	return out
}

// legacy: AD untuk format lama (NOL2/NOL1) yang hanya mengenal satu AD mentah.
func (f *adFlag) legacy() []byte {
	if len(f.parts) > 1 {
		fatal("format lama (NOL2/NOL1) hanya mendukung satu -ad")
	}
	if len(f.parts) == 1 {
		return []byte(f.parts[0])
	}
	return nil
}

func cmdCrypt(enc bool, args []string) {
	fs := flag.NewFlagSet("enc/dec", flag.ExitOnError)
	kf := fs.String("k", "", "file key (32 byte biner atau 64 hex)")
	var ad adFlag
	fs.Var(&ad, "ad", "associated data (dikirim terbuka, diautentikasi); boleh diulang, tiap -ad satu bagian")
	level := fs.Int("level", nol.DefaultLevel, "enc: level keamanan NOL3 1..5 (makin tinggi makin sering pivot kunci)")
	minLevel := fs.Int("min-level", 1, "dec: tolak file NOL3 dengan level di bawah ini")
	format := fs.Int("format", 3, "enc: format keluaran, 3 (default) atau 2 (format lama, satu core)")
	workers := fs.Int("j", 0, "jumlah core (0 = semua)")
	fs.Parse(args)
	if *kf == "" || fs.NArg() != 2 {
		fatal("pakai: nol enc|dec -k keyfile [-ad teks]... [-level 3] [-j n] in out")
	}
	key := loadKey(*kf)
	inPath, outPath := fs.Arg(0), fs.Arg(1)
	if inPath != "-" && outPath != "-" && sameFile(inPath, outPath) {
		fatal("file masukan dan keluaran tidak boleh sama")
	}
	in, err := openInput(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer in.Close()
	if enc {
		var run func(w io.Writer) error
		switch *format {
		case 3:
			if _, ok := nol.Levels[*level]; !ok {
				fatal("level harus 1..5")
			}
			opts := &nol.StreamOptions{Level: *level, AD: ad.bytes(), Workers: *workers}
			run = func(w io.Writer) error {
				sw, err := nol.NewStreamWriter3(w, key, opts)
				if err != nil {
					return err
				}
				if _, err := io.Copy(sw, in); err != nil {
					return err
				}
				return sw.Close()
			}
		case 2:
			lad := ad.legacy()
			run = func(w io.Writer) error { return encryptStream(key, lad, in, w) }
		default:
			fatal("format harus 3 atau 2")
		}
		if err := withOutput(outPath, 0o644, run); err != nil {
			fatal("%v", err)
		}
		return
	}
	r := bufio.NewReaderSize(in, 1<<17)
	head, _ := r.Peek(4)
	decFail := func(err error) {
		if outPath == "-" {
			fatal("%v (keluaran ke stdout TIDAK LENGKAP, buang)", err)
		}
		fatal("%v (tidak ada yang ditulis)", err)
	}
	switch {
	case string(head) == "NOL3":
		opts := &nol.StreamOptions{AD: ad.bytes(), MinLevel: *minLevel, Workers: *workers}
		sr, err := nol.NewStreamReader3(r, key, opts)
		if err != nil {
			fatal("%v (tidak ada yang ditulis)", err)
		}
		if err := withOutput(outPath, 0o600, func(w io.Writer) error {
			_, err := io.Copy(w, sr)
			return err
		}); err != nil {
			decFail(err)
		}
	case bytes.Equal(head, magicStream):
		lad := ad.legacy()
		if err := withOutput(outPath, 0o600, func(w io.Writer) error {
			return decryptStream(key, lad, r, w)
		}); err != nil {
			decFail(err)
		}
	case bytes.Equal(head, magic):
		a, err := nol.NewAEAD(key)
		if err != nil {
			fatal("%v", err)
		}
		decryptV1(a, string(ad.legacy()), r, outPath)
	default:
		fatal("format file tidak dikenali")
	}
}

// decryptV1 membaca format lama NOL1 (satu blok AEAD, seluruh file di memori), agar file lama tetap terbuka.
func decryptV1(a cipher.AEAD, adTxt string, r io.Reader, outPath string) {
	in, err := io.ReadAll(r)
	if err != nil {
		fatal("%v", err)
	}
	ad := append(append([]byte(nil), magic...), adTxt...)
	if len(in) < len(magic)+nol.NonceSize+nol.TagSize {
		fatal("format file tidak dikenali")
	}
	nonce := in[len(magic) : len(magic)+nol.NonceSize]
	pt, err := a.Open(nil, nonce, in[len(magic)+nol.NonceSize:], ad)
	if err != nil {
		fatal("autentikasi gagal: key, AD, atau file salah / rusak (tidak ada yang ditulis)")
	}
	writeAll(outPath, pt, 0o600)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

func cmdMAC(args []string) {
	fs := flag.NewFlagSet("mac", flag.ExitOnError)
	kf := fs.String("k", "", "file key (32 byte biner atau 64 hex)")
	size := fs.Int("size", 32, "panjang tag (byte, 1..255)")
	fs.Parse(args)
	if *kf == "" {
		fatal("pakai: nol mac -k keyfile [-size 32] [file ...]")
	}
	key := loadKey(*kf)
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		m, err := nol.NewMAC(key, *size)
		if err != nil {
			fatal("%v", err)
		}
		r, err := openInput(name)
		if err != nil {
			fatal("%v", err)
		}
		_, err = io.Copy(m, r)
		r.Close()
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("%x  %s\n", m.Sum(nil), name)
	}
}

func cmdXOF(args []string) {
	fs := flag.NewFlagSet("xof", flag.ExitOnError)
	n := fs.Int64("n", 64, "jumlah byte keluaran")
	raw := fs.Bool("raw", false, "tulis byte mentah ke stdout (bukan hex)")
	fs.Parse(args)
	if *n < 0 || fs.NArg() > 1 {
		fatal("pakai: nol xof [-n 64] [-raw] [file]")
	}
	if !*raw && *n > 1<<20 {
		fatal("untuk keluaran > 1 MiB pakai -raw")
	}
	name := "-"
	if fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	x := nol.NewXOF()
	r, err := openInput(name)
	if err != nil {
		fatal("%v", err)
	}
	_, err = io.Copy(x, r)
	r.Close()
	if err != nil {
		fatal("%v", err)
	}
	if *raw {
		w := bufio.NewWriterSize(os.Stdout, 1<<16)
		if _, err := io.CopyN(w, x, *n); err != nil {
			fatal("%v", err)
		}
		if err := w.Flush(); err != nil {
			fatal("%v", err)
		}
		return
	}
	out := make([]byte, *n)
	x.Read(out)
	fmt.Printf("%x\n", out)
}

func cmdSigKeygen(args []string) {
	fs := flag.NewFlagSet("sig-keygen", flag.ExitOnError)
	height := fs.Int("height", 10, "tinggi pohon (1..16): 2^tinggi tanda tangan")
	priv := fs.String("priv", "", "file kunci privat (izin 0600)")
	pub := fs.String("pub", "", "file kunci publik")
	force := fs.Bool("force", false, "boleh menimpa file kunci yang sudah ada")
	fs.Parse(args)
	if *priv == "" || *pub == "" || *priv == "-" || *priv == *pub {
		fatal("pakai: nol sig-keygen [-height 10] [-force] -priv sk -pub pk (dua file berbeda, priv bukan \"-\")")
	}
	refuseOverwrite(*force, *priv, *pub)
	k, err := nol.GenerateKey(rand.Reader, *height)
	if err != nil {
		fatal("%v", err)
	}
	blob, _ := k.MarshalBinary()
	writeAll(*priv, blob, 0o600)
	writeAll(*pub, k.Public().Bytes(), 0o644)
	fmt.Printf("kunci dibuat: %d tanda tangan tersedia, ukuran tanda tangan %d byte\n", k.Remaining(), nol.SignatureSize(*height))
}

func cmdSign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	priv := fs.String("priv", "", "file kunci privat")
	out := fs.String("o", "", "file tanda tangan (default: <file>.nolsig, atau stdout bila file = \"-\")")
	fs.Parse(args)
	if *priv == "" || *priv == "-" || fs.NArg() != 1 {
		fatal("pakai: nol sign -priv sk [-o sig] file")
	}
	dst := *out
	if dst == "" {
		dst = fs.Arg(0) + ".nolsig"
		if fs.Arg(0) == "-" {
			dst = "-"
		}
	}
	// Lock eksklusif: dua proses "nol sign" pada kunci yang sama akan membaca indeks yang sama.
	// File lock dibuat dengan O_EXCL (portabel, tanpa syscall khusus OS). Bila proses mati
	// mendadak, lock tertinggal dan sign berikutnya menolak: aman, hapus manual setelah dicek.
	lock := *priv + ".lock"
	lf, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fatal("%s ada: kunci sedang dipakai proses lain, atau proses sebelumnya mati mendadak. "+
				"Pastikan tidak ada \"nol sign\" lain yang jalan, lalu hapus file itu.", lock)
		}
		fatal("%v", err)
	}
	fmt.Fprintf(lf, "%d\n", os.Getpid())
	lf.Close()
	cleanups = append(cleanups, func() { os.Remove(lock) })
	defer os.Remove(lock)

	k, err := nol.ParsePrivateKey(readAll(*priv))
	if err != nil {
		fatal("%v", err)
	}
	// pesan dibaca streaming (memori tetap); stdin tidak bisa di-Seek, jadi dibaca ke memori
	var msg io.ReadSeeker
	if fs.Arg(0) == "-" {
		msg = bytes.NewReader(readAll("-"))
	} else {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			fatal("%v", err)
		}
		defer f.Close()
		msg = f
	}
	sig, err := k.SignReader(msg)
	if err != nil {
		if errors.Is(err, nol.ErrExhausted) {
			fatal("kunci habis: buat kunci baru (sig-keygen)")
		}
		fatal("%v", err)
	}
	blob, _ := k.MarshalBinary()
	if err := writeFileAtomic(*priv, blob, 0o600); err != nil { // state dulu (tahan crash), baru tanda tangan
		fatal("gagal menyimpan state kunci, tanda tangan DIBATALKAN: %v", err)
	}
	writeAll(dst, sig, 0o644)
	if dst == "-" {
		fmt.Fprintf(os.Stderr, "ditandatangani -> stdout (sisa %d tanda tangan)\n", k.Remaining())
	} else {
		fmt.Printf("ditandatangani -> %s (sisa %d tanda tangan)\n", dst, k.Remaining())
	}
}

func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubf := fs.String("pub", "", "file kunci publik")
	sigf := fs.String("sig", "", "file tanda tangan")
	fs.Parse(args)
	if *pubf == "" || *sigf == "" || fs.NArg() != 1 {
		fatal("pakai: nol verify -pub pk -sig sig file")
	}
	pub, err := nol.ParsePublicKey(readAll(*pubf))
	if err != nil {
		fatal("%v", err)
	}
	sig := readAll(*sigf)
	msg, err := openInput(fs.Arg(0))
	if err != nil {
		fatal("%v", err)
	}
	defer msg.Close()
	ok, err := nol.VerifyReader(pub, msg, sig)
	if err != nil {
		fatal("%v", err)
	}
	if !ok {
		fmt.Println("TIDAK SAH")
		os.Exit(1)
	}
	fmt.Println("sah")
}

func cmdSelftest() {
	ok := true
	check := func(name string, c bool) {
		if c {
			fmt.Println("  ok    " + name)
		} else {
			fmt.Println("  GAGAL " + name)
			ok = false
		}
	}
	var s, c nol.State
	for i := range s {
		s[i] = uint64(i)*0x0123456789abcdef + 7
	}
	c = s
	c.Permute(nol.Rounds)
	c.PermuteInv(nol.Rounds)
	check("permutasi 24 ronde bisa dibalik", c == s)
	e := nol.Sum384(nil)
	check("hash('') cocok referensi Python", hex.EncodeToString(e[:]) == "192e85c3211e197bae2f0af7c23a3ce39f2374a634fde51d9e32e04df5c7f79ef783286697bb6a24370f3e136c8bb48f")
	a3 := nol.Sum384([]byte("abc"))
	check("hash('abc') cocok referensi Python", hex.EncodeToString(a3[:]) == "b67bfdb92efb8258849116eb08a2992c39b09307438191d31fdf96f5ec97a6445be519ab15caddabec3c2b13982626b6")
	key, nonce := make([]byte, 32), make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(i)
	}
	a, _ := nol.NewAEAD(key)
	ct := a.Seal(nil, nonce, []byte("halo"), []byte("ad"))
	check("seal cocok referensi Python", hex.EncodeToString(ct) == "109002c2301628b18dcbdc3fb3f19ccb4254d02424551513251a31ac07eaf161d6c9e5fd")
	pt, err := a.Open(nil, nonce, ct, []byte("ad"))
	check("open round-trip", err == nil && string(pt) == "halo")
	ct[0] ^= 1
	_, err = a.Open(nil, nonce, ct, []byte("ad"))
	check("tamper ditolak", err != nil)
	x := nol.NewXOF()
	x.Write([]byte("abc"))
	xo := make([]byte, 32)
	x.Read(xo)
	check("XOF('abc') cocok referensi Python", hex.EncodeToString(xo) == "43cb9ace47127f953bf7c8e0c6803303082ba0b52d57d1cd70a3a8b45d29e455")
	mk, _ := nol.NewMAC(key, 32)
	mk.Write([]byte("abc"))
	check("MAC('abc') cocok referensi Python", hex.EncodeToString(mk.Sum(nil)) == "710738ceb461fa834ca436cc65d6665c1eba962be2e293b18bf692f90f9421dc")
	a2, _ := nol.NewAEAD2(key)
	check("NOL-AE2 seal cocok referensi Python", hex.EncodeToString(a2.Seal(nil, nonce, []byte("halo"), []byte("ad"))) == "40743115adda76fa16eab17f38c99d48db72436628b7b775cdc19a86e70adfc1ea337149")
	var c3 bytes.Buffer
	w3, _ := nol.NewStreamWriter3(&c3, key, &nol.StreamOptions{Level: 5, AD: [][]byte{[]byte("a"), []byte("b")}, Log2Chunk: 10, Rand: bytes.NewReader(make([]byte, 24))})
	w3.Write(bytes.Repeat([]byte("x"), 3000))
	w3.Close()
	h3, _ := nol.Sum(c3.Bytes(), 32)
	check("NOL3 level 5 (pivot) cocok referensi Python", hex.EncodeToString(h3) == "41cf64eeb1dcbb2fc59a4698c00365f0777b005dc11a7959802eff4c9b298fd7")
	r3, err := nol.NewStreamReader3(bytes.NewReader(c3.Bytes()), key, &nol.StreamOptions{AD: [][]byte{[]byte("a"), []byte("b")}})
	if err == nil {
		got, err2 := io.ReadAll(r3)
		err = err2
		check("NOL3 dekripsi round-trip", err == nil && bytes.Equal(got, bytes.Repeat([]byte("x"), 3000)))
	} else {
		check("NOL3 dekripsi round-trip", false)
	}
	th, _ := nol.SumTree([]byte("abc"), 48)
	check("NOL-TH('abc') cocok referensi Python", hex.EncodeToString(th) == "1750a73add060b7580b33ee73e4710f2df022bc38bb9a52505487135b8138fdd53bfadf457f20633a53453231e15b6ce")
	seed := make([]byte, nol.SeedSize)
	for i := range seed {
		seed[i] = byte(i*3 + 1)
	}
	k, _ := nol.NewPrivateKeyFromSeed(seed, 2)
	sig, _ := k.Sign([]byte("pesan"))
	check("tanda tangan sah", nol.Verify(k.Public(), []byte("pesan"), sig))
	check("tanda tangan pesan lain ditolak", !nol.Verify(k.Public(), []byte("pesan lain"), sig))
	if !ok {
		os.Exit(1)
	}
	fmt.Println("semua OK")
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "hash":
		cmdHash(args)
	case "mac":
		cmdMAC(args)
	case "xof":
		cmdXOF(args)
	case "keygen":
		cmdKeygen(args)
	case "enc":
		cmdCrypt(true, args)
	case "dec":
		cmdCrypt(false, args)
	case "sig-keygen":
		cmdSigKeygen(args)
	case "sign":
		cmdSign(args)
	case "verify":
		cmdVerify(args)
	case "selftest":
		cmdSelftest()
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}
