package main

// Perintah untuk format langka: XTH1 (ambang k-dari-n), XTL1 (kunci-waktu), XDN1 (bisa disangkal).

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"time"

	xueue "github.com/Xyra77/Xueue"
)

func encCommon(inPath, outPath string, open func(w io.Writer) (*xueue.StdWriter, error)) {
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

func loadPubs(paths []string) []*xueue.RecipientPublicKey {
	var pubs []*xueue.RecipientPublicKey
	for _, f := range paths {
		pubs = append(pubs, loadPub(f))
	}
	return pubs
}

// ---------------------------------------------------------------- XTH1

func encThreshold(inPath, outPath string, to []string, k int, o *xueue.StdOptions) {
	pubs := loadPubs(to)
	if len(pubs) < 2 || k < 2 || k > len(pubs) {
		fatal("-threshold k butuh 2 <= k <= jumlah -to (minimal 2 penerima)")
	}
	encCommon(inPath, outPath, func(w io.Writer) (*xueue.StdWriter, error) {
		return xueue.NewThresholdWriter(w, pubs, k, o)
	})
	fmt.Fprintf(os.Stderr, "xueue: file ambang %d dari %d penerima. Tiap penerima: xueue share -sk miliknya.xsk -to penggabung.xpk %s bagian.xsh\n",
		k, len(pubs), outPath)
}

func cmdShare(args []string) {
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	sk := fs.String("sk", "", "kunci privat pemegang bagian (.xsk)")
	to := fs.String("to", "", "kunci publik penggabung (.xpk) yang akan membuka file")
	force := fs.Bool("f", false, "timpa file keluaran")
	fs.Parse(args)
	if *sk == "" || *to == "" || fs.NArg() != 2 {
		fatal("pakai: xueue share -sk milikku.xsk -to penggabung.xpk file.xth bagian.xsh")
	}
	refuseOverwrite(*force, fs.Arg(1))
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fatal("%v", err)
	}
	defer f.Close()
	s, err := xueue.ThresholdShare(bufio.NewReader(f), loadPriv(*sk))
	if err != nil {
		fatal("%v", err)
	}
	defer s.Wipe()
	b, err := s.Seal(loadPub(*to))
	if err != nil {
		fatal("%v", err)
	}
	writeAll(fs.Arg(1), b, 0o600)
	fmt.Fprintf(os.Stderr, "xueue: bagian %d dari %d (ambang %d), terenkripsi untuk penggabung\n", s.Index, s.N, s.K)
}

func decThreshold(r io.Reader, peek func(int) ([]byte, error), skf string, sharePaths []string, so *xueue.StdOptions) (io.Reader, error) {
	if skf == "" {
		fatal("file XTH1 butuh -sk kunci.xsk penggabung dan -share bagian.xsh (boleh diulang)")
	}
	sk := loadPriv(skf)
	var shares []*xueue.Share
	for _, p := range sharePaths {
		s, err := xueue.OpenShare(readAll(p), sk)
		if err != nil {
			fatal("%s: %v", p, err)
		}
		shares = append(shares, s)
	}
	// penggabung yang juga pemegang bagian: ikutkan bagiannya sendiri
	if hdr, err := peek(8); err == nil && len(hdr) == 8 {
		if full, err := peek(8 + int(hdr[5])*(32+1088+49)); err == nil {
			if own, err := xueue.ThresholdShare(bytes.NewReader(full), sk); err == nil {
				dup := false
				for _, s := range shares {
					dup = dup || s.Index == own.Index
				}
				if !dup {
					shares = append(shares, own)
				}
			}
		}
	}
	tr, err := xueue.NewThresholdReader(r, shares, so)
	if err != nil {
		return nil, err
	}
	if bad := tr.BadShares(); len(bad) > 0 {
		fmt.Fprintf(os.Stderr, "xueue: PERINGATAN: bagian nomor %v palsu atau rusak; file tetap terbuka dengan bagian lain\n", bad)
	}
	return tr, nil
}

// ---------------------------------------------------------------- XTL1

func encTimeLock(inPath, outPath string, d time.Duration, t uint64, o *xueue.StdOptions) {
	rate := xueue.SquaringsPerSecond(time.Second)
	if t == 0 {
		if d <= 0 {
			fatal("-lock butuh durasi positif, mis. -lock 2h")
		}
		t = uint64(math.Ceil(rate * d.Seconds()))
	}
	encCommon(inPath, outPath, func(w io.Writer) (*xueue.StdWriter, error) {
		return xueue.NewTimeLockWriter(w, t, o)
	})
	est := time.Duration(float64(t) / rate * float64(time.Second))
	fmt.Fprintf(os.Stderr, "xueue: kunci-waktu %d kuadrat (titik periksa pertama di %d).\n", t, t/4096)
	fmt.Fprintf(os.Stderr, "xueue:   di mesin ini (%.0f kuadrat/dtk): sekitar %v\n", rate, est.Round(time.Second))
	fmt.Fprintf(os.Stderr, "xueue:   penyerang dengan GMP di mesin setara: sekitar %v (%.1fx lebih cepat, terukur)\n",
		(time.Duration(float64(est) / xueue.GMPFactor)).Round(time.Second), xueue.GMPFactor)
	fmt.Fprintf(os.Stderr, "xueue:   CPU yang lebih cepat atau perangkat keras khusus bisa lebih cepat lagi; anggap ini batas atas kasar.\n")
}

func decTimeLock(r io.Reader, statePath string, maxLock time.Duration, so *xueue.StdOptions) (io.Reader, error) {
	p, err := xueue.ReadTimeLockPuzzle(r)
	if err != nil {
		return nil, err
	}
	// perkiraan dulu: file jahat bisa meminta 2^42 kuadrat (berbulan-bulan); tolak di atas -max-lock (celah G)
	rate := xueue.SquaringsPerSecond(300 * time.Millisecond)
	est := time.Duration(float64(p.T) / rate * float64(time.Second))
	fmt.Fprintf(os.Stderr, "xueue: puzzle %d kuadrat, perkiraan di mesin ini %v", p.T, est.Round(time.Second))
	if p.Checkpoints() > 0 {
		fmt.Fprintf(os.Stderr, "; %d titik periksa (puzzle palsu ketahuan di %d kuadrat pertama)\n", p.Checkpoints(), p.T/4096)
	} else {
		fmt.Fprintln(os.Stderr, "; file versi lama tanpa titik periksa: puzzle palsu baru ketahuan di akhir")
	}
	if est > maxLock {
		fatal("perkiraan %v melebihi -max-lock %v; bila file ini memang dipercaya, jalankan lagi dengan -max-lock yang lebih besar",
			est.Round(time.Hour), maxLock)
	}
	var st *xueue.TimeLockState
	if statePath != "" {
		if b, err := os.ReadFile(statePath); err == nil {
			if st, err = xueue.UnmarshalTimeLockState(b, p); err != nil {
				fatal("%s: %v", statePath, err)
			}
			fmt.Fprintf(os.Stderr, "xueue: melanjutkan dari %d/%d kuadrat\n", st.Done, p.T)
		}
	}
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() { <-sig; close(stop) }()
	defer signal.Stop(sig)
	start := time.Now()
	var lastSave time.Time
	var from uint64
	if st != nil {
		from = st.Done
	}
	save := func(s *xueue.TimeLockState) {
		if statePath != "" {
			if err := writeFileAtomic(statePath, p.MarshalState(s), 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "\nxueue: gagal menyimpan status: %v\n", err)
			}
		}
	}
	var cur *xueue.TimeLockState
	progress := func(done, total uint64) {
		el := time.Since(start).Seconds()
		rate := float64(done-from) / math.Max(el, 1e-9)
		left := time.Duration(float64(total-done) / math.Max(rate, 1) * float64(time.Second)).Round(time.Second)
		fmt.Fprintf(os.Stderr, "\rxueue: %5.1f%%  %.0f kuadrat/dtk  sisa sekitar %v   ", 100*float64(done)/float64(total), rate, left)
	}
	cur = st
	for {
		next, err := p.Solve(cur, func(done, total uint64) {
			progress(done, total)
		}, stopAfter(stop, 30*time.Second))
		cur = next
		if err == nil {
			break
		}
		if !errors.Is(err, xueue.ErrTimeLockStopped) {
			return nil, err
		}
		select {
		case <-stop:
			save(cur)
			if statePath == "" {
				fatal("\ndihentikan; tanpa -state kemajuan hilang (pakai -state berkas untuk melanjutkan nanti)")
			}
			fatal("\ndihentikan di %d/%d kuadrat; jalankan perintah yang sama untuk melanjutkan", cur.Done, p.T)
		default:
			if time.Since(lastSave) > 25*time.Second {
				save(cur)
				lastSave = time.Now()
			}
		}
	}
	fmt.Fprintln(os.Stderr)
	if statePath != "" {
		save(cur)
	}
	return p.OpenTimeLock(r, cur, so)
}

// stopAfter: saluran yang ditutup saat stop ditutup atau setelah d (untuk menyimpan status berkala).
func stopAfter(stop <-chan struct{}, d time.Duration) <-chan struct{} {
	c := make(chan struct{})
	go func() {
		select {
		case <-stop:
		case <-time.After(d):
		}
		close(c)
	}()
	return c
}

// ---------------------------------------------------------------- XDN1

func encDeniable(inPath, decoyPath, outPath, passFile, decoyPassFile string, capacity int64) {
	if inPath == "-" || decoyPath == "-" {
		fatal("-deniable butuh file biasa (ukurannya harus diketahui), bukan stdin")
	}
	open := func(p string) (*os.File, int64) {
		f, err := os.Open(p)
		if err != nil {
			fatal("%v", err)
		}
		st, err := f.Stat()
		if err != nil {
			fatal("%v", err)
		}
		return f, st.Size()
	}
	f1, n1 := open(inPath)
	defer f1.Close()
	pw1 := readPasswordAs(passFile, "XUEUE_PASS", "password isi utama: ", true)
	contents := []xueue.DeniableContent{{Password: pw1, Data: bufio.NewReader(f1), Size: n1}}
	if decoyPath != "" {
		f2, n2 := open(decoyPath)
		defer f2.Close()
		pw2 := readPasswordAs(decoyPassFile, "XUEUE_PASS2", "password umpan: ", true)
		contents = append(contents, xueue.DeniableContent{Password: pw2, Data: bufio.NewReader(f2), Size: n2})
		if capacity == 0 && xueue.DeniableClass(n2) < xueue.DeniableClass(max(n1, n2)) {
			fmt.Fprintf(os.Stderr, "xueue: PERINGATAN: isi utama butuh kontainer %s, umpan cukup %s. Penyerang yang tahu panjang umpan\n"+
				"xueue: bisa curiga. Pakai -capacity yang sama untuk semua file XDN1-mu, atau umpan yang lebih besar.\n",
				mib(xueue.DeniableClass(max(n1, n2))), mib(xueue.DeniableClass(n2)))
		}
	}
	if err := withOutput(outPath, 0o644, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, 1<<16)
		if err := xueue.WriteDeniableCapacity(bw, capacity, contents...); err != nil {
			return err
		}
		return bw.Flush()
	}); err != nil {
		fatal("%v", err)
	}
}

func decDeniable(inPath, outPath, passFile string) {
	if inPath == "-" {
		fatal("dec -deniable butuh file biasa, bukan stdin")
	}
	f, err := os.Open(inPath)
	if err != nil {
		fatal("%v", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		fatal("%v", err)
	}
	d, err := xueue.OpenDeniable(f, st.Size(), readPasswordAs(passFile, "XUEUE_PASS", "password: ", false))
	if err != nil {
		fatal("%v (tidak ada yang ditulis)", err)
	}
	if err := withPlainOutput(outPath, func(w io.Writer) error {
		_, err := io.Copy(w, d)
		return err
	}); err != nil {
		fatal("%v (tidak ada yang ditulis)", err)
	}
}

func mib(n int64) string { return fmt.Sprintf("%d MiB", (n+8)>>20) }
