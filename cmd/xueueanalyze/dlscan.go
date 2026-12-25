package main

// dlscan: pemindaian differential-linear menyeluruh. Untuk SETIAP perbedaan masukan satu bit dan setiap ronde,
// ukur bias tiap bit beda keluaran (topeng linear 1 bit) dan paritas tiap PASANGAN bit beda keluaran (topeng 2 bit),
// sesudah difusi ronde terakhir dikupas (tanpa kunci). Ambang signifikansi memakai koreksi Bonferroni atas
// semua uji yang dilakukan di satu ronde, sehingga "tertembus" berarti bias nyata, bukan kebetulan dari banyak uji.
//
//   ae2inv: XUE-AE2 r ronde, beda pada nonce (128 bit), keystream 256 bit dikupas, kunci acak tiap sampel
//   perm:   permutasi XUE-P r ronde, beda pada state (512 bit), keluaran 512 bit dikupas

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	xueue "github.com/Xyra77/Xueue"
)

type dlResult struct {
	diff          int
	maxZ1, maxZ2  float64
	argZ1         int
	argZ2a, argZ2 int
	hits1, hits2  int
}

// zThreshold: |z| dua sisi untuk peluang salah total alpha atas m uji (Bonferroni, pendekatan ekor normal).
func zThreshold(m float64, alpha float64) float64 {
	p := alpha / m / 2
	// cari z dengan erfc(z/sqrt2)/2 = p
	lo, hi := 0.0, 40.0
	for i := 0; i < 200; i++ {
		mid := (lo + hi) / 2
		if math.Erfc(mid/math.Sqrt2)/2 > p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return hi
}

func dlSample(target string, rounds, diff int, rng *rand.Rand, out []byte) {
	rb := func(b []byte) {
		for i := 0; i < len(b); i += 8 {
			binary.LittleEndian.PutUint64(b[i:], rng.Uint64())
		}
	}
	switch target {
	case "ae2inv":
		var key [32]byte
		var n0 [16]byte
		rb(key[:])
		rb(n0[:])
		n1 := n0
		n1[diff/8] ^= 1 << (diff % 8)
		a, _ := xueue.NewAEAD2Rounds(key[:], rounds)
		zero := make([]byte, 32)
		k0 := peel(a.Seal(nil, n0[:], zero, nil)[:32])
		k1 := peel(a.Seal(nil, n1[:], zero, nil)[:32])
		for i := range out {
			out[i] = k0[i] ^ k1[i]
		}
	case "perm":
		var in [xueue.StateSize]byte
		rb(in[:])
		var s0, s1 xueue.State
		s0.SetBytes(in[:])
		in[diff/8] ^= 1 << (diff % 8)
		s1.SetBytes(in[:])
		s0.Permute(rounds)
		s1.Permute(rounds)
		s0.InvDiffusion()
		s1.InvDiffusion()
		y0, y1 := s0.Bytes(), s1.Bytes()
		for i := range out {
			out[i] = y0[i] ^ y1[i]
		}
	}
}

func dlOne(target string, rounds, diff, n int, pairs bool, seed uint64, thr1, thr2 float64) dlResult {
	width := 256
	if target == "perm" {
		width = 512
	}
	words := n / 64
	v := make([][]uint64, width)
	for i := range v {
		v[i] = make([]uint64, words)
	}
	rng := rand.New(rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), byte(diff), byte(diff >> 8), byte(rounds), 'd', 'l'}))
	out := make([]byte, width/8)
	for s := 0; s < n; s++ {
		dlSample(target, rounds, diff, rng, out)
		w, b := s/64, uint64(1)<<(s%64)
		for i := 0; i < width; i++ {
			if out[i/8]>>(i%8)&1 != 0 {
				v[i][w] |= b
			}
		}
	}
	res := dlResult{diff: diff}
	c := make([]int, width)
	sd := math.Sqrt(float64(n) / 4)
	for i := range v {
		for _, x := range v[i] {
			c[i] += bits.OnesCount64(x)
		}
		z := math.Abs(float64(c[i])-float64(n)/2) / sd
		if z > res.maxZ1 {
			res.maxZ1, res.argZ1 = z, i
		}
		if z > thr1 {
			res.hits1++
		}
	}
	if pairs {
		for i := 0; i < width; i++ {
			vi := v[i]
			for j := i + 1; j < width; j++ {
				vj := v[j]
				cij := 0
				for k := range vi {
					cij += bits.OnesCount64(vi[k] & vj[k])
				}
				p := c[i] + c[j] - 2*cij
				z := math.Abs(float64(p)-float64(n)/2) / sd
				if z > res.maxZ2 {
					res.maxZ2, res.argZ2a, res.argZ2 = z, i, j
				}
				if z > thr2 {
					res.hits2++
				}
			}
		}
	}
	return res
}

// cmdDLConfirm menguji ulang SATU hipotesis yang ditentukan sebelumnya (beda -> pasangan bit i,j) dengan benih baru:
// ini satu uji, tanpa koreksi banyak uji. Bias nyata membuat |z| tumbuh sebanding akar N; kebetulan hilang.
func cmdDLConfirm(target string, rounds, diff, bi, bj, n int, seed uint64) {
	width := 256
	if target == "perm" {
		width = 512
	}
	rng := rand.New(rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), byte(diff), byte(rounds), 'c', 'f'}))
	out := make([]byte, width/8)
	cnt := 0
	for s := 0; s < n; s++ {
		dlSample(target, rounds, diff, rng, out)
		p := out[bi/8]>>(bi%8) ^ out[bj/8]>>(bj%8)
		if bj < 0 {
			p = out[bi/8] >> (bi % 8)
		}
		cnt += int(p & 1)
	}
	z := (float64(cnt) - float64(n)/2) / math.Sqrt(float64(n)/4)
	fmt.Printf("konfirmasi %s r=%d beda %d -> bit %d,%d: N = %d, paritas-1 = %d, z = %.2f (bias nyata akan tumbuh; |z| < 3 = acak)\n",
		target, rounds, diff, bi, bj, n, cnt, z)
}

func cmdDLScan(target string, rounds []int, n int, pairs bool, seed uint64) {
	nd, width := 128, 256
	switch target {
	case "ae2inv":
	case "perm":
		nd, width = 512, 512
	default:
		fmt.Fprintln(os.Stderr, "dlscan -target ae2inv | perm")
		os.Exit(2)
	}
	n = n / 64 * 64
	m1 := float64(nd * width)
	m2 := float64(nd * width * (width - 1) / 2)
	thr1, thr2 := zThreshold(m1, 0.01), zThreshold(m2, 0.01)
	fmt.Printf("== dlscan %s: %d perbedaan 1 bit x %d bit keluaran (dikupas), N = %d pasangan per perbedaan ==\n", target, nd, width, n)
	fmt.Printf("ambang Bonferroni (salah total 1%%): topeng 1 bit |z| > %.2f (%.0f uji), topeng 2 bit |z| > %.2f (%.0f uji)\n", thr1, m1, thr2, m2)
	fmt.Println(" ronde | beda tembus (1 bit) | max|z| 1 bit (beda->bit) | beda tembus (2 bit) | max|z| 2 bit (beda->bit,bit) | waktu")
	for _, r := range rounds {
		t0 := time.Now()
		res := make([]dlResult, nd)
		var wg sync.WaitGroup
		jobs := make(chan int)
		for w := 0; w < runtime.NumCPU(); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for d := range jobs {
					res[d] = dlOne(target, r, d, n, pairs, seed, thr1, thr2)
				}
			}()
		}
		for d := 0; d < nd; d++ {
			jobs <- d
		}
		close(jobs)
		wg.Wait()
		b1, b2 := 0, 0
		hit1, hit2 := 0, 0
		for d := range res {
			if res[d].maxZ1 > res[b1].maxZ1 {
				b1 = d
			}
			if res[d].maxZ2 > res[b2].maxZ2 {
				b2 = d
			}
			if res[d].hits1 > 0 {
				hit1++
			}
			if res[d].hits2 > 0 {
				hit2++
			}
		}
		p2 := "-"
		h2 := "-"
		if pairs {
			p2 = fmt.Sprintf("%7.2f (%d->%d,%d)", res[b2].maxZ2, b2, res[b2].argZ2a, res[b2].argZ2)
			h2 = fmt.Sprintf("%d/%d", hit2, nd)
		}
		fmt.Printf("   %3d | %19s | %8.2f (%d->%d) %10s | %19s | %28s | %v\n", r, fmt.Sprintf("%d/%d", hit1, nd),
			res[b1].maxZ1, b1, res[b1].argZ1, "", h2, p2, time.Since(t0).Round(time.Second))
		// lima perbedaan terkuat untuk ronde ini (dipakai untuk konfirmasi dengan N lebih besar)
		sort.Slice(res, func(i, j int) bool { return max(res[i].maxZ1, res[i].maxZ2) > max(res[j].maxZ1, res[j].maxZ2) })
		fmt.Printf("         terkuat:")
		for _, x := range res[:5] {
			fmt.Printf(" beda %d (%.1f/%.1f)", x.diff, x.maxZ1, x.maxZ2)
		}
		fmt.Println()
	}
}
