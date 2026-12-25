package main

// Uji waktu konstan gaya dudect (Reparaz, Balasch, Verbauwhede 2017, "Dude, is my code constant time?").
//
// Tiap target dijalankan dengan dua kelas masukan rahasia (mis. key nol vs key acak). Kelas dipilih
// acak per pengukuran dan semua masukan dibuat SEBELUM pengukuran dimulai. Lalu uji-t Welch
// membandingkan distribusi waktu kedua kelas, pada data mentah dan pada data yang dipotong di
// beberapa persentil (membuang ekor akibat interupsi/penjadwalan).
//
//	|t| < 4.5  : tidak ada kebocoran yang terdeteksi pada jumlah sampel ini
//	|t| >= 4.5 : indikasi kebocoran (ambang dudect)
//
// "Kontrol positif" adalah perbandingan byte yang BERHENTI DI BYTE PERTAMA YANG BEDA (sengaja bocor).
// Kalau kontrol positif tidak terdeteksi, alat ukurnya kurang peka dan hasil target lain tidak berarti.
// Lolos uji ini bukan bukti waktu konstan: hanya berarti tidak ada beda yang terlihat di mesin dan
// jumlah sampel ini.

import (
	"crypto/cipher"
	"fmt"
	"math"
	"runtime"
	"sort"
	"time"

	"github.com/Xyra77/Xueue"
)

type ctTarget struct {
	name string
	// prepare membuat masukan untuk pengukuran ke-i dengan kelas c (0 atau 1); dipanggil sebelum pengukuran.
	prepare func(i, c int, r *rng)
	// run menjalankan operasi yang diukur untuk pengukuran ke-i.
	run func(i int)
}

var ctSink byte

// leakyEqual: perbandingan TIDAK konstan-waktu (berhenti di byte pertama yang beda). Hanya kontrol positif.
//
//go:noinline
func leakyEqual(a, b []byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
		// kerja tambahan per byte yang cocok supaya bedanya cukup besar untuk terukur
		ctSink ^= a[i] * 31
		ctSink = ctSink<<1 | ctSink>>7
	}
	return true
}

func ctTargets(n int) []ctTarget {
	var ts []ctTarget

	{ // kontrol positif
		a := make([]byte, 64)
		bs := make([][]byte, n)
		ts = append(ts, ctTarget{
			name: "KONTROL POSITIF (sengaja bocor): banding berhenti di byte beda, beda di byte 0 vs 63",
			prepare: func(i, c int, r *rng) {
				b := make([]byte, 64)
				if c == 0 {
					b[0] = 1
				} else {
					b[63] = 1
				}
				bs[i] = b
			},
			run: func(i int) {
				if leakyEqual(a, bs[i]) {
					ctSink++
				}
			},
		})
	}

	{ // permutasi: state nol vs state acak
		in := make([]xueue.State, n)
		ts = append(ts, ctTarget{
			name: "XUE-P 24 ronde: state nol vs state acak",
			prepare: func(i, c int, r *rng) {
				if c == 1 {
					in[i] = randState(r)
				} else {
					in[i] = xueue.State{}
				}
			},
			run: func(i int) { in[i].Permute(xueue.Rounds) },
		})
	}

	// key acak dipakai dari kumpulan yang sudah dibuat (NewAEAD di luar pengukuran)
	const pool = 1024
	// kelas key nol juga memakai kumpulan 1024 objek terpisah, supaya pola akses memori kedua kelas sama
	zeroAEAD := make([]cipher.AEAD, pool)
	for j := range zeroAEAD {
		zeroAEAD[j], _ = xueue.NewAEAD(make([]byte, xueue.KeySize))
	}
	r0 := &rng{x: 12345}
	randAEAD := make([]cipher.AEAD, pool)
	for j := range randAEAD {
		k := make([]byte, xueue.KeySize)
		for b := range k {
			k[b] = byte(r0.next())
		}
		randAEAD[j], _ = xueue.NewAEAD(k)
	}
	nonce := make([]byte, xueue.NonceSize)
	pt := make([]byte, 64)
	ad := []byte("ad")

	{ // seal: key nol vs key acak
		which := make([]cipher.AEAD, n)
		ts = append(ts, ctTarget{
			name: "XUE-AE seal 64 B: key nol vs key acak",
			prepare: func(i, c int, r *rng) {
				if c == 1 {
					which[i] = randAEAD[r.next()%pool]
				} else {
					which[i] = zeroAEAD[r.next()%pool]
				}
			},
			run: func(i int) { ctSink ^= which[i].Seal(nil, nonce, pt, ad)[0] },
		})
	}

	{ // seal: plaintext nol vs plaintext acak (key tetap)
		pts := make([][]byte, n)
		a := randAEAD[0]
		ts = append(ts, ctTarget{
			name: "XUE-AE seal 64 B: plaintext nol vs plaintext acak",
			prepare: func(i, c int, r *rng) {
				p := make([]byte, 64)
				if c == 1 {
					for b := range p {
						p[b] = byte(r.next())
					}
				}
				pts[i] = p
			},
			run: func(i int) { ctSink ^= a.Seal(nil, nonce, pts[i], ad)[0] },
		})
	}

	{ // open: tag salah di byte pertama vs byte terakhir (perbandingan tag harus konstan-waktu)
		a := randAEAD[1]
		good := a.Seal(nil, nonce, pt, ad)
		cts := make([][]byte, n)
		ts = append(ts, ctTarget{
			name: "XUE-AE open 64 B: tag salah di byte pertama vs byte terakhir",
			prepare: func(i, c int, r *rng) {
				x := append([]byte(nil), good...)
				if c == 0 {
					x[len(pt)] ^= 1
				} else {
					x[len(x)-1] ^= 1
				}
				cts[i] = x
			},
			run: func(i int) {
				if _, err := a.Open(nil, nonce, cts[i], ad); err == nil {
					ctSink++
				}
			},
		})
	}

	{ // XUE-AE2 seal: key nol vs key acak (kumpulan objek terpisah untuk dua kelas, seperti XUE-AE)
		zero2 := make([]cipher.AEAD, pool)
		rand2 := make([]cipher.AEAD, pool)
		for j := 0; j < pool; j++ {
			zero2[j], _ = xueue.NewAEAD2(make([]byte, xueue.KeySize))
			k := make([]byte, xueue.KeySize)
			for b := range k {
				k[b] = byte(r0.next())
			}
			rand2[j], _ = xueue.NewAEAD2(k)
		}
		which := make([]cipher.AEAD, n)
		ts = append(ts, ctTarget{
			name: "XUE-AE2 seal 64 B: key nol vs key acak",
			prepare: func(i, c int, r *rng) {
				if c == 1 {
					which[i] = rand2[r.next()%pool]
				} else {
					which[i] = zero2[r.next()%pool]
				}
			},
			run: func(i int) { ctSink ^= which[i].Seal(nil, nonce, pt, ad)[0] },
		})
		a := rand2[1]
		good := a.Seal(nil, nonce, pt, ad)
		cts := make([][]byte, n)
		ts = append(ts, ctTarget{
			name: "XUE-AE2 open 64 B: tag salah di byte pertama vs byte terakhir",
			prepare: func(i, c int, r *rng) {
				x := append([]byte(nil), good...)
				if c == 0 {
					x[len(pt)] ^= 1
				} else {
					x[len(x)-1] ^= 1
				}
				cts[i] = x
			},
			run: func(i int) {
				if _, err := a.Open(nil, nonce, cts[i], ad); err == nil {
					ctSink++
				}
			},
		})
	}

	{ // hash: pesan nol vs pesan acak, panjang sama
		msgs := make([][]byte, n)
		ts = append(ts, ctTarget{
			name: "XUE-H 64 B: pesan nol vs pesan acak",
			prepare: func(i, c int, r *rng) {
				m := make([]byte, 64)
				if c == 1 {
					for b := range m {
						m[b] = byte(r.next())
					}
				}
				msgs[i] = m
			},
			run: func(i int) {
				s := xueue.Sum384(msgs[i])
				ctSink ^= s[0]
			},
		})
	}
	return ts
}

type welch struct {
	n    [2]float64
	mean [2]float64
	m2   [2]float64
}

func (w *welch) add(c int, x float64) { // algoritma Welford
	w.n[c]++
	d := x - w.mean[c]
	w.mean[c] += d / w.n[c]
	w.m2[c] += d * (x - w.mean[c])
}

func (w *welch) t() float64 {
	if w.n[0] < 2 || w.n[1] < 2 {
		return 0
	}
	v0 := w.m2[0] / (w.n[0] - 1)
	v1 := w.m2[1] / (w.n[1] - 1)
	den := math.Sqrt(v0/w.n[0] + v1/w.n[1])
	if den == 0 {
		return 0
	}
	return (w.mean[0] - w.mean[1]) / den
}

func cmdCT(n int) {
	hdr(fmt.Sprintf("uji waktu konstan gaya dudect (%d pengukuran per target, uji-t Welch, ambang |t| = 4.5)", n))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// persentil potong, seperti dudect: buang ekor atas yang makin agresif
	crops := []float64{1.0, 0.99, 0.95, 0.90, 0.80, 0.70, 0.50}
	fmt.Printf(" %-86s | %8s | %8s | %s\n", "target", "max|t|", "|t| mentah", "hasil")
	leakCtrl := false
	for ti, tg := range ctTargets(n) {
		r := &rng{x: uint64(1000 + ti)}
		class := make([]int, n)
		for i := range class {
			class[i] = int(r.next() & 1)
			tg.prepare(i, class[i], r)
		}
		for i := 0; i < n/10; i++ { // pemanasan
			tg.run(i)
		}
		dur := make([]float64, n)
		for i := 0; i < n; i++ {
			t0 := time.Now()
			tg.run(i)
			dur[i] = float64(time.Since(t0))
		}
		sorted := append([]float64(nil), dur...)
		sort.Float64s(sorted)
		maxT, rawT := 0.0, 0.0
		for _, p := range crops {
			th := sorted[int(p*float64(n-1))]
			var w welch
			for i, d := range dur {
				if d <= th {
					w.add(class[i], d)
				}
			}
			t := w.t()
			if p == 1.0 {
				rawT = t
			}
			if math.Abs(t) > maxT {
				maxT = math.Abs(t)
			}
		}
		verdict := "tidak terdeteksi bocor"
		if maxT >= 4.5 {
			verdict = "INDIKASI BOCOR"
		}
		if ti == 0 {
			leakCtrl = maxT >= 4.5
			if leakCtrl {
				verdict = "terdeteksi (alat ukur cukup peka)"
			} else {
				verdict = "TIDAK terdeteksi: alat ukur kurang peka, hasil di bawah tidak berarti"
			}
		}
		fmt.Printf(" %-86s | %8.1f | %8.1f | %s\n", tg.name, maxT, rawT, verdict)
	}
	if !leakCtrl {
		fmt.Println("peringatan: kontrol positif gagal terdeteksi; naikkan -ct atau jalankan di mesin yang lebih tenang")
	}
}
