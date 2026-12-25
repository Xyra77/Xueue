// xueue: CLI untuk Xueue (hash, enkripsi, tanda tangan hash-based). EKSPERIMENTAL, jangan dipakai
// untuk melindungi data nyata. Kode Go murni, hanya pustaka standar.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Xyra77/Xueue"
)

const usage = `xueue (EKSPERIMENTAL, belum pernah direview pihak lain)

  xueue hash [-size 48] [-tree] [file ...]    hash XUE-H (stdin bila tanpa file atau "-"); -tree: XUE-TH paralel
  xueue keygen [-o file] [-force]             key AEAD 32 byte acak (hex ke stdout, atau biner 0600 ke file)
  xueue enc -k keyfile [-ad teks]... [-level 3] [-j n] in out
                                            enkripsi XUE1: paralel, pivot kunci bertingkat (level 1..5), key
                                            commitment, AD banyak bagian (-ad diulang)
  xueue enc -p [-mem 32] [-passes 3] [-pass-file f] in out
                                            enkripsi dengan password (XPW1, KDF memory-hard; -mem dalam MiB)
  xueue enc -to teman.xpk [-to lain.xpk]... in out
                                            enkripsi untuk penerima kunci publik (XRC1: X25519 + ML-KEM-768)
  xueue enc -secure [-level 1..6] [-pad] [-stealth] [-verify] (-k f | -p | -to pub.xpk) in out
                                            XUE2 keamanan tinggi: kaskade XUE-AE2 + AES-256-GCM, -pad sembunyikan
                                            ukuran, -stealth setiap byte terlihat acak (tanpa penanda), -level 6
                                            paranoid (48 ronde, pivot tiap potongan, padding, cek ulang, kebersihan
                                            memori). -pad/-stealth/-verify/-level 6 otomatis memakai -secure
  xueue dec [-k keyfile | -sk kunci.xsk | -pass-file f] [-ad teks]... [-min-level n] [-max-mem 1024] in out
                                            dekripsi (plaintext ditahan di memori sampai seluruh file terautentikasi,
                                            sampai -buffer 64 MiB); format dikenali otomatis (XUE1/XPW1/XRC1, juga NOL lama
                                            NOL3/NOL2/NOL1); file siluman butuh -stealth (dan -mem/-passes yang
                                            sama bila berpassword); gagal => kode keluar 1,
                                            file tujuan tidak dibuat (ke stdout: keluaran tidak lengkap, buang)
  xueue pk-keygen [-force] -priv kunci.xsk -pub kunci.xpk
                                            kunci penerima (bagikan .xpk, simpan .xsk rahasia)
  xueue mac -k keyfile [-size 32] [file ...]  MAC XUE-MAC (sponge berkunci; key sama formatnya dengan keygen)
  xueue xof [-n 64] [-raw] [file]             XUE-XOF: n byte keluaran dari isi file/stdin (-raw: byte mentah)
  xueue sig-keygen [-height 10] [-force] -priv sk -pub pk   kunci XUE-SIG (BERSTATUS, tiap indeks sekali pakai)
  xueue sign -priv sk [-o sig] file           tanda tangan; kunci di-lock, state disimpan (fsync) SEBELUM tanda tangan ditulis
  xueue verify -pub pk -sig sig file          kode keluar 0 = sah, 1 = tidak sah
  xueue serve -sk server.xsk [-listen :7000] [-forward host:port -allow klien.xpk... | -open] [-min-level n]
                                            kanal aman XCH1 (X25519 + ML-KEM-768, kaskade XUE-AE2 + AES-GCM,
                                            pivot per level, sesi tahan putus/pindah IP); tanpa -forward:
                                            pipa stdin/stdout untuk satu sesi; -forward wajib -allow (atau
                                            -open bila memang sengaja terbuka untuk siapa pun)
  xueue connect -pub server.xpk [-sk klien.xsk] [-level 1..6] [-listen 127.0.0.1:port] host:port
                                            sambung ke serve; tanpa -listen: pipa stdin/stdout,
                                            dengan -listen: tunnel lokal (mis. ssh -p port 127.0.0.1); alamat
                                            non-loopback ditolak kecuali -listen-any
  xueue fingerprint kunci.xpk|kunci.xsk ...   sidik jari kunci untuk dicocokkan lewat jalur lain
  xueue enc -std [-xue] [-level 1..6] [-pad] -k k.bin | -p | -to a.xpk  in out
                                            XUE3 mode standar (AES-256-GCM, HKDF-SHA-512, Argon2id, X25519+ML-KEM-768);
                                            -xue menambah lapisan XUE-AE2; DISARANKAN untuk data nyata
  xueue enc -threshold k -to a.xpk -to b.xpk -to c.xpk... in out
                                            XTH1 ambang: file hanya terbuka bila k dari n penerima bekerja sama
  xueue share -sk milikku.xsk -to penggabung.xpk file.xth bagian.xsh
                                            XTH1: kirim bagianmu, terenkripsi, ke orang yang akan membuka file
  xueue dec -sk penggabung.xsk -share a.xsh [-share b.xsh]... file.xth out
                                            XTH1: buka dengan k bagian (bagian penggabung sendiri ikut otomatis)
  xueue enc -lock 72h | -lock-t n in out    XTL1 kunci-waktu: baru bisa dibuka setelah sekian lama komputasi
                                            berurutan (puzzle RSW); tidak ada kunci yang bisa mempercepat
  xueue dec [-state s.bin] [-max-lock 720h] file.xtl out
                                            XTL1: pecahkan puzzle (Ctrl-C menyimpan kemajuan ke -state); puzzle
                                            palsu ketahuan di titik periksa pertama (t/4096)
  xueue enc -deniable [-decoy umpan.txt] [-capacity MiB] [-pass-file f] [-decoy-pass-file g] rahasia.txt out
                                            XDN1 bisa disangkal: dua password membuka dua isi berbeda, seluruh file
                                            tampak acak, dan tidak bisa dibuktikan ada isi kedua
  xueue dec -deniable [-pass-file f] in out XDN1: buka isi milik password ini
  xueue version                             versi, versi Go, dan apakah runtime/secret aktif
  xueue doctor                              periksa sistem: swap, hibernasi, enkripsi disk, core dump, ptrace, mlock
  xueue selftest                              cek cepat kebenaran terhadap vektor referensi Python

Password: prompt tanpa echo di terminal (Linux/macOS), atau -pass-file (baris pertama), atau variabel
lingkungan XUEUE_PASS (XUEUE_PASS2 untuk password umpan XDN1). Password tidak pernah diterima lewat argumen (terlihat oleh proses lain).
"-" berarti stdin/stdout. enc/dec memakai memori tetap berapa pun ukuran file.
`

// cleanups dijalankan oleh fatal sebelum keluar (os.Exit melewati defer), mis. melepas lock kunci.
var cleanups []func()

func fatal(format string, a ...any) {
	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
	// galat dari pustaka sudah berawalan "xueue: "; jangan dicetak dobel
	fmt.Fprintln(os.Stderr, "xueue: "+strings.TrimPrefix(fmt.Sprintf(format, a...), "xueue: "))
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
	b := readSecret(path)
	if len(b) == xueue.KeySize {
		return b
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != xueue.KeySize {
		fatal("file key harus 32 byte biner atau 64 karakter hex")
	}
	return k
}

func cmdHash(args []string) {
	fs := flag.NewFlagSet("hash", flag.ExitOnError)
	size := fs.Int("size", xueue.DefaultHashSize, "panjang digest (byte, 1..255)")
	tree := fs.Bool("tree", false, "XUE-TH: hash pohon paralel (cepat untuk file besar; hasil BERBEDA dari XUE-H)")
	fs.Parse(args)
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		newH := xueue.NewHash
		if *tree {
			newH = xueue.NewTreeHash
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
	k := make([]byte, xueue.KeySize)
	if _, err := rand.Read(k); err != nil {
		fatal("%v", err)
	}
	if *out == "" {
		fmt.Println(hex.EncodeToString(k))
		return
	}
	writeAll(*out, k, 0o600)
}

// adFlag: -ad boleh diulang; tiap -ad menjadi satu bagian AD.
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

func cmdCrypt(enc bool, args []string) {
	fs := flag.NewFlagSet("enc/dec", flag.ExitOnError)
	kf := fs.String("k", "", "file key (32 byte biner atau 64 hex)")
	var ad, to adFlag
	fs.Var(&ad, "ad", "associated data (dikirim terbuka, diautentikasi); boleh diulang, tiap -ad satu bagian")
	fs.Var(&to, "to", "enc: file kunci publik penerima (.xpk); boleh diulang")
	usePW := fs.Bool("p", false, "enc: pakai password")
	passFile := fs.String("pass-file", "", "baca password dari baris pertama file ini")
	skf := fs.String("sk", "", "dec: file kunci privat penerima (.xsk)")
	memMiB := fs.Int("mem", 32, "enc -p: memori KDF password dalam MiB (pangkat 2, 1..65536)")
	passes := fs.Int("passes", 3, "enc -p: putaran KDF password (1..16)")
	maxMemMiB := fs.Int("max-mem", 1024, "dec: batas memori KDF password yang diizinkan, MiB (pangkat 2)")
	level := fs.Int("level", xueue.DefaultLevel, "enc: level keamanan 1..5 (XUE1) atau 1..6 (XUE2; default 4)")
	secureF := fs.Bool("secure", false, "enc: format XUE2 keamanan tinggi (kaskade XUE-AE2 + AES-256-GCM)")
	padF := fs.Bool("pad", false, "enc: sembunyikan ukuran file (padding Padme); otomatis -secure")
	stealthF := fs.Bool("stealth", false, "siluman: setiap byte file terlihat acak; dec harus memakai -stealth juga")
	verifyF := fs.Bool("verify", false, "enc: dekripsi ulang setiap potongan setelah dienkripsi (deteksi fault)")
	hardenF := fs.Bool("harden", false, "kebersihan memori: tanpa core dump, kunci RAM bila diizinkan (otomatis di level 6)")
	minLevel := fs.Int("min-level", 1, "dec: tolak file dengan level di bawah ini")
	workers := fs.Int("j", 0, "jumlah core (0 = semua)")
	stdF := fs.Bool("std", false, "enc: format XUE3 mode standar (AES-256-GCM, HKDF, Argon2id, ML-KEM); DISARANKAN untuk data nyata")
	xueF := fs.Bool("xue", false, "enc -std: tambahkan lapisan XUE-AE2 di dalam AES-256-GCM")
	argonMem := fs.Int("argon-mem", 64, "enc -std -p: memori Argon2id dalam MiB (pangkat 2)")
	argonT := fs.Int("argon-t", 3, "enc -std -p: putaran Argon2id (1..16)")
	argonP := fs.Int("argon-p", 4, "enc -std -p: jalur paralel Argon2id")
	thresh := fs.Int("threshold", 0, "enc: XTH1, file hanya terbuka bila k dari semua -to bekerja sama (k >= 2)")
	var shares adFlag
	fs.Var(&shares, "share", "dec XTH1: bagian dari pemegang lain (hasil xueue share); boleh diulang")
	lockD := fs.Duration("lock", 0, "enc: XTL1, kunci-waktu; file baru bisa dibuka setelah sekian lama komputasi (mis. 2h, 72h)")
	lockT := fs.Uint64("lock-t", 0, "enc: XTL1 dengan jumlah kuadrat yang ditentukan langsung")
	stateF := fs.String("state", "", "dec XTL1: berkas status untuk menyimpan dan melanjutkan kemajuan")
	maxLock := fs.Duration("max-lock", 720*time.Hour, "dec XTL1: tolak puzzle yang perkiraannya lebih lama dari ini")
	bufMiB := fs.Int("buffer", 64, "dec: tahan plaintext sampai sebesar ini (MiB) di memori sampai seluruh file terautentikasi")
	capF := fs.Int64("capacity", 0, "enc -deniable: kapasitas isi minimal dalam MiB (sama untuk semua file XDN1-mu)")
	deniableF := fs.Bool("deniable", false, "XDN1: file yang bisa disangkal (dua password, dua isi, seluruh file tampak acak)")
	decoyF := fs.String("decoy", "", "enc -deniable: file umpan yang terbuka dengan password kedua")
	decoyPass := fs.String("decoy-pass-file", "", "enc -deniable: password umpan dari file (atau XUEUE_PASS2)")
	fs.Parse(args)
	if fs.NArg() != 2 {
		fatal("pakai: xueue enc|dec [-k keyfile | -p | -to pub.xpk | -sk priv.xsk] [-ad teks]... in out")
	}
	inPath, outPath := fs.Arg(0), fs.Arg(1)
	if *bufMiB < 0 {
		fatal("-buffer harus >= 0")
	}
	plainBufLimit = *bufMiB << 20
	if inPath != "-" && outPath != "-" && sameFile(inPath, outPath) {
		fatal("file masukan dan keluaran tidak boleh sama")
	}
	levelSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "level" {
			levelSet = true
		}
	})
	secure := *secureF || *padF || *stealthF || *verifyF || *level == 6
	if *hardenF || (enc && *level == 6) {
		harden(true)
	} else if secure || !enc {
		harden(false) // tetap matikan dump secara diam-diam untuk mode aman dan dekripsi
	}
	stdLevel := func() int {
		if levelSet {
			return *level
		}
		return 3
	}
	so := func() *xueue.StdOptions {
		return &xueue.StdOptions{Level: stdLevel(), Pad: *padF, XueLayer: *xueF, Verify: *verifyF, AD: ad.bytes()}
	}
	if *deniableF {
		if enc {
			encDeniable(inPath, *decoyF, outPath, *passFile, *decoyPass, *capF<<20)
		} else {
			decDeniable(inPath, outPath, *passFile)
		}
		return
	}
	if enc && *thresh != 0 {
		encThreshold(inPath, outPath, to.parts, *thresh, so())
		return
	}
	if enc && (*lockD != 0 || *lockT != 0) {
		encTimeLock(inPath, outPath, *lockD, *lockT, so())
		return
	}
	if enc && (*stdF || *xueF) {
		if *stealthF {
			fatal("-stealth hanya untuk XUE2 (-secure)")
		}
		lv := *level
		if !levelSet {
			lv = 3
		}
		encStd(inPath, outPath, *kf, *usePW, to.parts, *passFile,
			xueue.Argon2Params{Time: uint32(*argonT), MemoryKiB: uint32(*argonMem) * 1024, Parallelism: uint8(*argonP)},
			&xueue.StdOptions{Level: lv, Pad: *padF, XueLayer: *xueF, Verify: *verifyF, AD: ad.bytes()})
		return
	}
	if enc && secure {
		lv := *level
		if !levelSet {
			lv = xueue.DefaultSecureLevel
		}
		encSecure(fs, inPath, outPath, lv, *kf, *usePW, to.parts, *passFile, *memMiB, *passes, *workers,
			ad.bytes(), xueue.SecureOptions{Pad: *padF, Stealth: *stealthF, Verify: *verifyF})
		return
	}
	if !enc && *stealthF {
		decStealth(inPath, outPath, *kf, *skf, *passFile, *memMiB, *passes, *maxMemMiB, *minLevel, *workers, ad.bytes())
		return
	}
	if enc {
		modes := 0
		for _, on := range []bool{*kf != "", *usePW, len(to.parts) > 0} {
			if on {
				modes++
			}
		}
		if modes != 1 {
			fatal("enc butuh tepat satu dari: -k keyfile, -p (password), -to kunci.xpk")
		}
		if _, ok := xueue.LevelParams(*level); !ok {
			fatal("level harus 1..5")
		}
		opts := &xueue.StreamOptions{Level: *level, AD: ad.bytes(), Workers: *workers}
		var open func(w io.Writer) (*xueue.StreamWriter, error)
		switch {
		case *kf != "":
			key := loadKey(*kf)
			open = func(w io.Writer) (*xueue.StreamWriter, error) { return xueue.NewStreamWriter(w, key, opts) }
		case *usePW:
			ml, ok := mibToLog2(*memMiB)
			if !ok {
				fatal("-mem harus pangkat 2 antara 1 dan 65536 (MiB)")
			}
			pw := readPassword(*passFile, true)
			p := xueue.PasswordParams{MemLog2: ml, Passes: *passes}
			open = func(w io.Writer) (*xueue.StreamWriter, error) { return xueue.NewPasswordWriter(w, pw, p, opts) }
		default:
			var pubs []*xueue.RecipientPublicKey
			for _, f := range to.parts {
				pk, err := xueue.ParseRecipientPublicKey(readAll(f))
				if err != nil {
					fatal("%s: %v", f, err)
				}
				pubs = append(pubs, pk)
			}
			open = func(w io.Writer) (*xueue.StreamWriter, error) { return xueue.NewRecipientWriter(w, pubs, opts) }
		}
		in, err := openInput(inPath)
		if err != nil {
			fatal("%v", err)
		}
		defer in.Close()
		if err := withOutput(outPath, 0o644, func(w io.Writer) error {
			sw, err := open(w)
			if err != nil {
				return err
			}
			if _, err := io.Copy(sw, in); err != nil {
				return err
			}
			return sw.Close()
		}); err != nil {
			fatal("%v", err)
		}
		return
	}
	in, err := openInput(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer in.Close()
	r := bufio.NewReaderSize(in, 1<<17)
	head, _ := r.Peek(4)
	opts := &xueue.StreamOptions{AD: ad.bytes(), MinLevel: *minLevel, Workers: *workers}
	var pt io.Reader
	switch f := xueue.DetectFormat(head); f {
	case xueue.FormatXUE1:
		if *kf == "" {
			fatal("file XUE1 butuh -k keyfile")
		}
		pt, err = xueue.NewStreamReader(r, loadKey(*kf), opts)
	case xueue.FormatXPW1:
		ml, ok := mibToLog2(*maxMemMiB)
		if !ok {
			fatal("-max-mem harus pangkat 2 antara 1 dan 65536 (MiB)")
		}
		pt, err = xueue.NewPasswordReader(r, readPassword(*passFile, false), ml, opts)
	case xueue.FormatXUE3:
		so := &xueue.StdOptions{AD: ad.bytes(), MinLevel: *minLevel}
		if head2, _ := r.Peek(8); len(head2) == 8 && head2[7]&2 != 0 {
			pt, err = xueue.NewStdPasswordReader(r, readPassword(*passFile, false), uint32(*maxMemMiB)*1024, so)
		} else {
			if *kf == "" {
				fatal("file XUE3 ini butuh -k keyfile")
			}
			pt, err = xueue.NewStdReader(r, loadKey(*kf), so)
		}
	case xueue.FormatXTH1:
		pt, err = decThreshold(r, r.Peek, *skf, shares.parts, &xueue.StdOptions{AD: ad.bytes(), MinLevel: *minLevel})
	case xueue.FormatXTL1:
		pt, err = decTimeLock(r, *stateF, *maxLock, &xueue.StdOptions{AD: ad.bytes(), MinLevel: *minLevel})
	case xueue.FormatXRC3:
		if *skf == "" {
			fatal("file XRC3 butuh -sk kunci.xsk")
		}
		sk, perr := xueue.ParseRecipientPrivateKey(readSecret(*skf))
		if perr != nil {
			fatal("%s: %v", *skf, perr)
		}
		pt, err = xueue.NewStdRecipientReader(r, sk, &xueue.StdOptions{AD: ad.bytes(), MinLevel: *minLevel})
	case xueue.FormatXUE2:
		sopts := &xueue.SecureOptions{AD: ad.bytes(), MinLevel: *minLevel, Workers: *workers}
		if head2, _ := r.Peek(8); len(head2) == 8 && head2[7]&2 != 0 {
			ml, ok := mibToLog2(*maxMemMiB)
			if !ok {
				fatal("-max-mem harus pangkat 2 antara 1 dan 65536 (MiB)")
			}
			pt, err = xueue.NewSecurePasswordReader(r, readPassword(*passFile, false), xueue.PasswordParams{}, ml, sopts)
		} else {
			if *kf == "" {
				fatal("file XUE2 ini butuh -k keyfile")
			}
			pt, err = xueue.NewSecureReader(r, loadKey(*kf), sopts)
		}
	case xueue.FormatXRC2:
		if *skf == "" {
			fatal("file XRC2 butuh -sk kunci.xsk")
		}
		sk, perr := xueue.ParseRecipientPrivateKey(readSecret(*skf))
		if perr != nil {
			fatal("%s: %v", *skf, perr)
		}
		pt, err = xueue.NewSecureRecipientReader(r, sk, &xueue.SecureOptions{AD: ad.bytes(), MinLevel: *minLevel, Workers: *workers})
	case xueue.FormatXRC1:
		if *skf == "" {
			fatal("file XRC1 butuh -sk kunci.xsk")
		}
		sk, perr := xueue.ParseRecipientPrivateKey(readSecret(*skf))
		if perr != nil {
			fatal("%s: %v", *skf, perr)
		}
		pt, err = xueue.NewRecipientReader(r, sk, opts)
	case xueue.FormatNOL3, xueue.FormatNOL2, xueue.FormatNOL1:
		if *kf == "" {
			fatal("file NOL lama butuh -k keyfile")
		}
		fmt.Fprintf(os.Stderr, "xueue: file format lama %s (keluarga NOL), dibuka dalam mode kompatibel\n", f)
		pt, err = xueue.NewLegacyReader(r, loadKey(*kf), opts)
	default:
		fatal("format file tidak dikenali (file siluman? pakai -stealth; file yang bisa disangkal? pakai -deniable)")
	}
	if err != nil {
		fatal("%v (tidak ada yang ditulis)", err)
	}
	if err := withPlainOutput(outPath, func(w io.Writer) error {
		_, err := io.Copy(w, pt)
		return err
	}); err != nil {
		if outPath == "-" {
			fatal("%v (keluaran ke stdout TIDAK LENGKAP, buang)", err)
		}
		fatal("%v (tidak ada yang ditulis)", err)
	}
}

// encSecure: enkripsi XUE2 / XRC2.
func encStd(inPath, outPath, kf string, usePW bool, to []string, passFile string, a xueue.Argon2Params, o *xueue.StdOptions) {
	modes := 0
	for _, on := range []bool{kf != "", usePW, len(to) > 0} {
		if on {
			modes++
		}
	}
	if modes != 1 {
		fatal("enc -std butuh tepat satu dari: -k keyfile, -p (password), -to kunci.xpk")
	}
	if o.Level < 1 || o.Level > 6 {
		fatal("level harus 1..6")
	}
	var open func(w io.Writer) (*xueue.StdWriter, error)
	switch {
	case kf != "":
		key := loadKey(kf)
		open = func(w io.Writer) (*xueue.StdWriter, error) { return xueue.NewStdWriter(w, key, o) }
	case usePW:
		if a.MemoryKiB == 0 || a.MemoryKiB&(a.MemoryKiB-1) != 0 {
			fatal("-argon-mem harus pangkat 2 (MiB)")
		}
		pw := readPassword(passFile, true)
		open = func(w io.Writer) (*xueue.StdWriter, error) { return xueue.NewStdPasswordWriter(w, pw, a, o) }
	default:
		var pubs []*xueue.RecipientPublicKey
		for _, f := range to {
			pk, err := xueue.ParseRecipientPublicKey(readAll(f))
			if err != nil {
				fatal("%s: %v", f, err)
			}
			pubs = append(pubs, pk)
		}
		open = func(w io.Writer) (*xueue.StdWriter, error) { return xueue.NewStdRecipientWriter(w, pubs, o) }
	}
	in, err := openInput(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer in.Close()
	if err := withOutput(outPath, 0o644, func(w io.Writer) error {
		sw, err := open(w)
		if err != nil {
			return err
		}
		if _, err := io.Copy(sw, in); err != nil {
			return err
		}
		return sw.Close()
	}); err != nil {
		fatal("%v", err)
	}
}

func encSecure(fs *flag.FlagSet, inPath, outPath string, level int, kf string, usePW bool, to []string, passFile string,
	memMiB, passes, workers int, ad [][]byte, o xueue.SecureOptions) {
	modes := 0
	for _, on := range []bool{kf != "", usePW, len(to) > 0} {
		if on {
			modes++
		}
	}
	if modes != 1 {
		fatal("enc butuh tepat satu dari: -k keyfile, -p (password), -to kunci.xpk")
	}
	if _, ok := xueue.SecureLevelParams(level); !ok {
		fatal("level XUE2 harus 1..6")
	}
	o.Level, o.AD, o.Workers = level, ad, workers
	var open func(w io.Writer) (*xueue.SecureWriter, error)
	switch {
	case kf != "":
		key := loadKey(kf)
		open = func(w io.Writer) (*xueue.SecureWriter, error) { return xueue.NewSecureWriter(w, key, &o) }
	case usePW:
		ml, ok := mibToLog2(memMiB)
		if !ok {
			fatal("-mem harus pangkat 2 antara 1 dan 65536 (MiB)")
		}
		pw := readPassword(passFile, true)
		p := xueue.PasswordParams{MemLog2: ml, Passes: passes}
		if o.Stealth {
			fmt.Fprintf(os.Stderr, "xueue: siluman + password: saat dekripsi pakai -stealth -mem %d -passes %d (tidak tersimpan di file)\n", memMiB, passes)
		}
		open = func(w io.Writer) (*xueue.SecureWriter, error) { return xueue.NewSecurePasswordWriter(w, pw, p, &o) }
	default:
		if o.Stealth {
			fatal("mode siluman tidak tersedia untuk kunci publik (X25519/ML-KEM punya struktur yang bisa dikenali)")
		}
		var pubs []*xueue.RecipientPublicKey
		for _, f := range to {
			pk, err := xueue.ParseRecipientPublicKey(readAll(f))
			if err != nil {
				fatal("%s: %v", f, err)
			}
			pubs = append(pubs, pk)
		}
		open = func(w io.Writer) (*xueue.SecureWriter, error) { return xueue.NewSecureRecipientWriter(w, pubs, &o) }
	}
	in, err := openInput(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer in.Close()
	if err := withOutput(outPath, 0o644, func(w io.Writer) error {
		sw, err := open(w)
		if err != nil {
			return err
		}
		if _, err := io.Copy(sw, in); err != nil {
			return err
		}
		return sw.Close()
	}); err != nil {
		fatal("%v", err)
	}
}

// decStealth: dekripsi XUE2 siluman (tidak ada penanda; key atau password harus diberikan).
func decStealth(inPath, outPath, kf, skf, passFile string, memMiB, passes, maxMemMiB, minLevel, workers int, ad [][]byte) {
	if skf != "" {
		fatal("mode siluman tidak tersedia untuk kunci publik")
	}
	in, err := openInput(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer in.Close()
	o := &xueue.SecureOptions{AD: ad, MinLevel: minLevel, Workers: workers, Stealth: true}
	var pt io.Reader
	if kf != "" {
		pt, err = xueue.NewSecureReader(in, loadKey(kf), o)
	} else {
		ml, ok := mibToLog2(memMiB)
		mx, ok2 := mibToLog2(maxMemMiB)
		if !ok || !ok2 {
			fatal("-mem dan -max-mem harus pangkat 2 antara 1 dan 65536 (MiB)")
		}
		pt, err = xueue.NewSecurePasswordReader(in, readPassword(passFile, false), xueue.PasswordParams{MemLog2: ml, Passes: passes}, mx, o)
	}
	if err != nil {
		fatal("%v (tidak ada yang ditulis)", err)
	}
	if err := withPlainOutput(outPath, func(w io.Writer) error {
		_, err := io.Copy(w, pt)
		return err
	}); err != nil {
		if outPath == "-" {
			fatal("%v (keluaran ke stdout TIDAK LENGKAP, buang)", err)
		}
		fatal("%v (tidak ada yang ditulis)", err)
	}
}

// mibToLog2: MiB (pangkat 2) -> log2 jumlah blok 64 byte (1 MiB = 2^14 blok).
func mibToLog2(mib int) (int, bool) {
	if mib < 1 || mib > 65536 || mib&(mib-1) != 0 {
		return 0, false
	}
	l := 14
	for m := mib; m > 1; m >>= 1 {
		l++
	}
	return l, true
}

// readPassword: -pass-file, lalu XUEUE_PASS, lalu prompt tanpa echo di terminal (/dev/tty + stty).
// Password tidak pernah ditampilkan; bila tidak ada cara menyembunyikannya, program berhenti.
func readPassword(passFile string, confirm bool) []byte {
	return readPasswordAs(passFile, "XUEUE_PASS", "password: ", confirm)
}

// readPasswordAs: password dari file, variabel lingkungan env, atau prompt terminal dengan label prompt.
func readPasswordAs(passFile, env, prompt string, confirm bool) []byte {
	var pw []byte
	switch {
	case passFile != "":
		b := readSecret(passFile)
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[:i]
		}
		pw = bytes.TrimSuffix(b, []byte("\r"))
	case os.Getenv(env) != "":
		pw = []byte(os.Getenv(env))
		// hapus dari lingkungan proses: /proc/<pid>/environ dan proses anak (stty) tidak lagi melihatnya (celah I)
		os.Unsetenv(env)
	default:
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			fatal("tidak ada terminal untuk prompt password: pakai -pass-file atau XUEUE_PASS")
		}
		defer tty.Close()
		ask := func(prompt string) []byte {
			fmt.Fprint(tty, prompt)
			off := exec.Command("stty", "-echo")
			off.Stdin = tty
			if err := off.Run(); err != nil {
				fatal("tidak bisa menyembunyikan ketikan password (stty): pakai -pass-file atau XUEUE_PASS")
			}
			line, rerr := bufio.NewReader(tty).ReadString('\n')
			on := exec.Command("stty", "echo")
			on.Stdin = tty
			on.Run()
			fmt.Fprintln(tty)
			if rerr != nil && line == "" {
				fatal("password tidak terbaca")
			}
			return []byte(strings.TrimRight(line, "\r\n"))
		}
		pw = ask(prompt)
		if confirm && !bytes.Equal(pw, ask("ulangi "+prompt)) {
			fatal("password tidak sama")
		}
	}
	if len(pw) == 0 {
		fatal("password kosong")
	}
	return pw
}

func cmdPKKeygen(args []string) {
	fs := flag.NewFlagSet("pk-keygen", flag.ExitOnError)
	priv := fs.String("priv", "", "file kunci privat (.xsk, izin 0600)")
	pub := fs.String("pub", "", "file kunci publik (.xpk, dibagikan)")
	force := fs.Bool("force", false, "boleh menimpa file yang sudah ada")
	fs.Parse(args)
	if *priv == "" || *pub == "" || *priv == "-" || *priv == *pub {
		fatal("pakai: xueue pk-keygen [-force] -priv kunci.xsk -pub kunci.xpk")
	}
	refuseOverwrite(*force, *priv, *pub)
	k, err := xueue.GenerateRecipientKey()
	if err != nil {
		fatal("%v", err)
	}
	writeAll(*priv, k.Bytes(), 0o600)
	writeAll(*pub, k.Public().Bytes(), 0o644)
	fmt.Printf("kunci penerima dibuat: bagikan %s, simpan %s (rahasia)\n", *pub, *priv)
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
		fatal("pakai: xueue mac -k keyfile [-size 32] [file ...]")
	}
	key := loadKey(*kf)
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		m, err := xueue.NewMAC(key, *size)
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
		fatal("pakai: xueue xof [-n 64] [-raw] [file]")
	}
	if !*raw && *n > 1<<20 {
		fatal("untuk keluaran > 1 MiB pakai -raw")
	}
	name := "-"
	if fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	x := xueue.NewXOF()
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
		fatal("pakai: xueue sig-keygen [-height 10] [-force] -priv sk -pub pk (dua file berbeda, priv bukan \"-\")")
	}
	refuseOverwrite(*force, *priv, *pub)
	k, err := xueue.GenerateKey(rand.Reader, *height)
	if err != nil {
		fatal("%v", err)
	}
	blob, _ := k.MarshalBinary()
	writeAll(*priv, blob, 0o600)
	writeAll(*pub, k.Public().Bytes(), 0o644)
	fmt.Printf("kunci dibuat: %d tanda tangan tersedia, ukuran tanda tangan %d byte\n", k.Remaining(), xueue.SignatureSize(*height))
}

func cmdSign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	priv := fs.String("priv", "", "file kunci privat")
	out := fs.String("o", "", "file tanda tangan (default: <file>.xuesig, atau stdout bila file = \"-\")")
	fs.Parse(args)
	if *priv == "" || *priv == "-" || fs.NArg() != 1 {
		fatal("pakai: xueue sign -priv sk [-o sig] file")
	}
	dst := *out
	if dst == "" {
		dst = fs.Arg(0) + ".xuesig"
		if fs.Arg(0) == "-" {
			dst = "-"
		}
	}
	// Lock eksklusif: dua proses "xueue sign" pada kunci yang sama akan membaca indeks yang sama.
	// File lock dibuat dengan O_EXCL (portabel, tanpa syscall khusus OS). Bila proses mati
	// mendadak, lock tertinggal dan sign berikutnya menolak: aman, hapus manual setelah dicek.
	lock := *priv + ".lock"
	lf, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fatal("%s ada: kunci sedang dipakai proses lain, atau proses sebelumnya mati mendadak. "+
				"Pastikan tidak ada \"xueue sign\" lain yang jalan, lalu hapus file itu.", lock)
		}
		fatal("%v", err)
	}
	fmt.Fprintf(lf, "%d\n", os.Getpid())
	lf.Close()
	cleanups = append(cleanups, func() { os.Remove(lock) })
	defer os.Remove(lock)

	k, err := xueue.ParsePrivateKey(readSecret(*priv))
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
		if errors.Is(err, xueue.ErrExhausted) {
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
		fatal("pakai: xueue verify -pub pk -sig sig file")
	}
	pub, err := xueue.ParsePublicKey(readAll(*pubf))
	if err != nil {
		fatal("%v", err)
	}
	sig := readAll(*sigf)
	msg, err := openInput(fs.Arg(0))
	if err != nil {
		fatal("%v", err)
	}
	defer msg.Close()
	ok, err := xueue.VerifyReader(pub, msg, sig)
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
	var s, c xueue.State
	for i := range s {
		s[i] = uint64(i)*0x0123456789abcdef + 7
	}
	c = s
	c.Permute(xueue.Rounds)
	c.PermuteInv(xueue.Rounds)
	check("permutasi 24 ronde bisa dibalik", c == s)
	e := xueue.Sum384(nil)
	check("hash('') cocok referensi Python", hex.EncodeToString(e[:]) == "e8188d1bd42a6ec04a7972191a5c70499f90d75853be6d665bb7ca3155f0138d0f25e5641ebd1dc87c9adb2bc69db980")
	a3 := xueue.Sum384([]byte("abc"))
	check("hash('abc') cocok referensi Python", hex.EncodeToString(a3[:]) == "8b8816d6975d6243fb1e5da687840382950f7296996f6e978e9e1b1d2631b197b632b80ab8971a63e0b6aa9598dcbe90")
	key, nonce := make([]byte, 32), make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(i)
	}
	a, _ := xueue.NewAEAD(key)
	ct := a.Seal(nil, nonce, []byte("halo"), []byte("ad"))
	check("seal cocok referensi Python", hex.EncodeToString(ct) == "38fdb830115b7597f09b121ac4a41a248be7bcc310c0aed54398afa846a3cf30f8751b35")
	pt, err := a.Open(nil, nonce, ct, []byte("ad"))
	check("open round-trip", err == nil && string(pt) == "halo")
	ct[0] ^= 1
	_, err = a.Open(nil, nonce, ct, []byte("ad"))
	check("tamper ditolak", err != nil)
	x := xueue.NewXOF()
	x.Write([]byte("abc"))
	xo := make([]byte, 32)
	x.Read(xo)
	check("XOF('abc') cocok referensi Python", hex.EncodeToString(xo) == "672793bc5e5757eabd85eacab66c76ab53baceb626c80e6b84cacb4d6f3762f5")
	mk, _ := xueue.NewMAC(key, 32)
	mk.Write([]byte("abc"))
	check("MAC('abc') cocok referensi Python", hex.EncodeToString(mk.Sum(nil)) == "d396c4300c37b5004bf8f9ca76373f6739af30f4913d411654374bb8a63c32e9")
	a2, _ := xueue.NewAEAD2(key)
	check("XUE-AE2 seal cocok referensi Python", hex.EncodeToString(a2.Seal(nil, nonce, []byte("halo"), []byte("ad"))) == "6eb16ac3c5165a28102d67c635d8622c9ab9db99b7ffb2c5b17ec56b7f165bb2c6e0bb58")
	var c3 bytes.Buffer
	w3, _ := xueue.NewStreamWriter(&c3, key, &xueue.StreamOptions{Level: 5, AD: [][]byte{[]byte("a"), []byte("b")}, Log2Chunk: 10, Rand: bytes.NewReader(make([]byte, 24))})
	w3.Write(bytes.Repeat([]byte("x"), 3000))
	w3.Close()
	h3, _ := xueue.Sum(c3.Bytes(), 32)
	check("stream XUE1 level 5 (pivot) cocok referensi Python", hex.EncodeToString(h3) == "d3d2d7a6f882e161f42f500fb96cfa3e73ced9415347e457e1a283cf06c67905")
	r3, err := xueue.NewStreamReader(bytes.NewReader(c3.Bytes()), key, &xueue.StreamOptions{AD: [][]byte{[]byte("a"), []byte("b")}})
	if err == nil {
		got, err2 := io.ReadAll(r3)
		err = err2
		check("stream XUE1 dekripsi round-trip", err == nil && bytes.Equal(got, bytes.Repeat([]byte("x"), 3000)))
	} else {
		check("stream XUE1 dekripsi round-trip", false)
	}
	th, _ := xueue.SumTree([]byte("abc"), 48)
	check("XUE-TH('abc') cocok referensi Python", hex.EncodeToString(th) == "96089492cc2a0554ded51356fda1043561958f89c578d3677b471fd6dd68613343c4f04bef91d4605bd1b2c59995095b")
	seed := make([]byte, xueue.SeedSize)
	for i := range seed {
		seed[i] = byte(i*3 + 1)
	}
	k, _ := xueue.NewPrivateKeyFromSeed(seed, 2)
	sig, _ := k.Sign([]byte("pesan"))
	check("tanda tangan sah", xueue.Verify(k.Public(), []byte("pesan"), sig))
	check("tanda tangan pesan lain ditolak", !xueue.Verify(k.Public(), []byte("pesan lain"), sig))
	if !ok {
		os.Exit(1)
	}
	fmt.Println("semua OK")
}

// version diisi saat rilis: -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "hash":
		cmdHash(args)
	case "pk-keygen":
		cmdPKKeygen(args)
	case "doctor":
		cmdDoctor()
	case "version", "-version", "--version":
		fmt.Printf("xueue %s (%s, %s/%s, runtime/secret: %v)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH, xueue.SecretErasure)
	case "serve":
		cmdServe(args)
	case "connect":
		cmdConnect(args)
	case "fingerprint":
		for _, f := range args {
			if k, err := xueue.ParseRecipientPrivateKey(readSecret(f)); err == nil {
				fmt.Println(k.Public().Fingerprint(), f)
			} else {
				fmt.Println(loadPub(f).Fingerprint(), f)
			}
		}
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
	case "share":
		cmdShare(os.Args[2:])
	case "selftest":
		cmdSelftest()
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}
