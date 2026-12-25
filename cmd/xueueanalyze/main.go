// xueueanalyze: alat serang-diri untuk Xueue, ditulis dengan Go murni. Jauh lebih cepat dari harness
// Python, jadi uji bisa dijalankan pada skala yang lebih besar (kubus 2^26+, sampel avalanche besar).
//
//	go run ./cmd/xueueanalyze [-n 2048] [-d 24] [-nb 18] [-t 20] [-r 1,2,3,...] <perintah>
//	perintah: avalanche | cube | bias | birthday | stream | branch | bound | noncecube | ct | all
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"math/bits"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Xyra77/Xueue"
)

type rng struct{ x uint64 }

func (r *rng) next() uint64 { // splitmix64
	r.x += 0x9e3779b97f4a7c15
	z := r.x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func randState(r *rng) (s xueue.State) {
	for i := range s {
		s[i] = r.next()
	}
	return
}

func parseRounds(s string) []int {
	var out []int
	for _, f := range strings.Split(s, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || v < 1 || v > xueue.MaxRounds {
			fmt.Fprintln(os.Stderr, "daftar ronde tidak valid:", s)
			os.Exit(2)
		}
		out = append(out, v)
	}
	return out
}

func wantSet(rounds []int) (map[int]bool, int) {
	m, mx := map[int]bool{}, 0
	for _, r := range rounds {
		m[r] = true
		if r > mx {
			mx = r
		}
	}
	return m, mx
}

func hdr(s string) { fmt.Printf("\n== %s ==\n", s) }

func cmdAvalanche(n int, rounds []int) {
	hdr(fmt.Sprintf("avalanche (512 bit masukan x 512 bit keluaran, %d sampel tiap pasangan)", n))
	fmt.Println(" ronde | rata2 flip |  min  |  max  | max|z| | #|z|>5 | tiap bit mempengaruhi tiap bit")
	sd := math.Sqrt(float64(n) / 4)
	for _, nr := range rounds {
		r := &rng{uint64(nr) * 7919}
		cnt := make([]int32, 512*512)
		for in := 0; in < 512; in++ {
			base := in * 512
			for k := 0; k < n; k++ {
				x := randState(r)
				y := x
				y[in>>6] ^= 1 << (uint(in) & 63)
				x.Permute(nr)
				y.Permute(nr)
				for w := 0; w < 8; w++ {
					d := x[w] ^ y[w]
					for d != 0 {
						cnt[base+w*64+bits.TrailingZeros64(d)]++
						d &= d - 1
					}
				}
			}
		}
		sum, minC, maxC, maxZ, over := 0.0, int32(math.MaxInt32), int32(0), 0.0, 0
		for _, c := range cnt {
			sum += float64(c)
			if c < minC {
				minC = c
			}
			if c > maxC {
				maxC = c
			}
			z := math.Abs(float64(c)-float64(n)/2) / sd
			if z > maxZ {
				maxZ = z
			}
			if z > 5 {
				over++
			}
		}
		full := "belum"
		if minC > 0 {
			full = "ya"
		}
		fmt.Printf("  %4d |   %.4f   | %.3f | %.3f | %5.1f | %6d | %s\n", nr,
			sum/float64(len(cnt))/float64(n), float64(minC)/float64(n), float64(maxC)/float64(n), maxZ, over, full)
	}
	fmt.Println("  (acak ideal: rata2 0.5; max|z| sekitar 4.7; #|z|>5 sekitar 0)")
}

func cmdCube(d int, rounds []int) {
	hdr(fmt.Sprintf("tes kubus: XOR keluaran atas 2^%d masukan (0 = distinguisher, ~256 = acak; dari 512 bit)", d))
	want, maxR := wantSet(rounds)
	type cube struct {
		name string
		pos  []int
	}
	r := &rng{2026}
	pick := func() []int {
		seen, pos := map[int]bool{}, []int{}
		for len(pos) < d {
			p := int(r.next() % 512)
			if !seen[p] {
				seen[p] = true
				pos = append(pos, p)
			}
		}
		return pos
	}
	var lane0, cols []int
	for j := 0; j < d; j++ {
		lane0 = append(lane0, j)
	}
	for j := 0; len(cols) < d; j++ {
		for i := 0; i < 4 && len(cols) < d; i++ {
			cols = append(cols, 128*i+j)
		}
	}
	cubes := []cube{{"acak #1", pick()}, {"acak #2", pick()}, {fmt.Sprintf("lane0 kolom 0..%d", d-1), lane0}, {fmt.Sprintf("%d bit pertama tiap kolom", d), cols}}
	fmt.Printf(" %-24s", "kubus")
	for _, rr := range rounds {
		fmt.Printf("r=%-4d", rr)
	}
	fmt.Println()
	for _, c := range cubes {
		t0 := time.Now()
		x := randState(r)
		for _, p := range c.pos {
			x[p>>6] &^= 1 << (uint(p) & 63)
		}
		acc := make([]xueue.State, maxR+1)
		total := uint64(1) << uint(d)
		for i := uint64(0); i < total; i++ {
			y := x
			for rr := 0; rr < maxR; rr++ {
				y.Round(rr)
				if want[rr+1] {
					a := &acc[rr+1]
					for w := range a {
						a[w] ^= y[w]
					}
				}
			}
			if i+1 < total {
				p := c.pos[bits.TrailingZeros64(i+1)]
				x[p>>6] ^= 1 << (uint(p) & 63)
			}
		}
		fmt.Printf(" %-24s", c.name)
		for _, rr := range rounds {
			nz := 0
			for _, w := range acc[rr] {
				nz += bits.OnesCount64(w)
			}
			fmt.Printf("%-6d", nz)
		}
		fmt.Printf("  [%.0f dtk]\n", time.Since(t0).Seconds())
	}
}

func cmdBias(nb int, rounds []int) {
	hdr(fmt.Sprintf("bias keluaran untuk input terstruktur (counter %d bit di lane 0, sisanya nol)", nb))
	want, maxR := wantSet(rounds)
	cnt := make([][512]int32, maxR+1)
	total := 1 << uint(nb)
	for i := 0; i < total; i++ {
		var s xueue.State
		s[0] = uint64(i)
		for rr := 0; rr < maxR; rr++ {
			s.Round(rr)
			if want[rr+1] {
				c := &cnt[rr+1]
				for w := 0; w < 8; w++ {
					v := s[w]
					for v != 0 {
						c[w*64+bits.TrailingZeros64(v)]++
						v &= v - 1
					}
				}
			}
		}
	}
	fmt.Println(" ronde | max|z| frekuensi bit-1 | #bit dengan |z|>4.5 (dari 512)")
	sd := math.Sqrt(float64(total) / 4)
	for _, rr := range rounds {
		maxZ, over := 0.0, 0
		for _, c := range cnt[rr] {
			z := math.Abs(float64(c)-float64(total)/2) / sd
			maxZ = math.Max(maxZ, z)
			if z > 4.5 {
				over++
			}
		}
		fmt.Printf("  %4d | %8.1f             | %d\n", rr, maxZ, over)
	}
}

func cmdBirthday(trials int) {
	hdr("tabrakan hash terpotong 32 bit")
	var res []float64
	for t := 0; t < trials; t++ {
		seen := make(map[uint32]struct{})
		base := uint64(t+1) * 0x9e3779b97f4a7c15
		for i := uint64(0); ; i++ {
			var m [8]byte
			binary.LittleEndian.PutUint64(m[:], base+i)
			d := xueue.Sum384(m[:])
			h := binary.LittleEndian.Uint32(d[:4])
			if _, ok := seen[h]; ok {
				res = append(res, float64(i+1))
				break
			}
			seen[h] = struct{}{}
		}
	}
	mean := 0.0
	for _, v := range res {
		mean += v
	}
	mean /= float64(len(res))
	exp := math.Sqrt(math.Pi / 2 * 4294967296)
	se := 0.655 * 65536 / math.Sqrt(float64(trials))
	fmt.Printf("%d percobaan: rata2 %.0f hash sampai tabrakan pertama; harapan acak %.0f (simpangan rata2 sekitar %.0f) => selisih %.1f simpangan\n",
		trials, mean, exp, se, (mean-exp)/se)
}

func cmdStream() {
	hdr("keystream AEAD (plaintext nol, nonce counter)")
	key := make([]byte, xueue.KeySize)
	for i := range key {
		key[i] = byte(i)
	}
	a, _ := xueue.NewAEAD(key)
	const msgs, per = 1 << 16, 64
	var counts [256]float64
	ones, nonce := 0, make([]byte, xueue.NonceSize)
	zero := make([]byte, per)
	for i := 0; i < msgs; i++ {
		binary.LittleEndian.PutUint64(nonce, uint64(i))
		ct := a.Seal(nil, nonce, zero, nil)
		for _, b := range ct[:per] {
			counts[b]++
			ones += bits.OnesCount8(b)
		}
	}
	n := float64(msgs * per)
	exp, chi := n/256, 0.0
	for _, c := range counts {
		chi += (c - exp) * (c - exp) / exp
	}
	fmt.Printf("%d byte: frekuensi bit-1 = %.5f (harapan 0.5 +- %.5f), chi-kuadrat byte = %.0f (harapan 255 +- 23)\n",
		int(n), float64(ones)/(n*8), 0.5/math.Sqrt(n*8), chi)
}

type v128 struct{ hi, lo uint64 }

func (a v128) xor(b v128) v128 { return v128{a.hi ^ b.hi, a.lo ^ b.lo} }
func (a v128) wt() int         { return bits.OnesCount64(a.hi) + bits.OnesCount64(a.lo) }

func unit(p int) v128 {
	if p < 64 {
		return v128{0, 1 << uint(p)}
	}
	return v128{1 << uint(p-64), 0}
}

func rotr(x v128, s uint) v128 {
	if s >= 64 {
		x.hi, x.lo = x.lo, x.hi
		s -= 64
	}
	if s == 0 {
		return x
	}
	return v128{x.hi>>s | x.lo<<(64-s), x.lo>>s | x.hi<<(64-s)}
}

// linLane: L (transpose=false) atau L^T (true) pada satu lane. L^T memutar ke arah sebaliknya.
func linLane(sh [4]uint, x v128, transpose bool) v128 {
	y := x
	for _, s := range sh {
		if transpose {
			s = (128 - s) % 128
		}
		y = y.xor(rotr(x, s))
	}
	return y
}

func minImage(sh [4]uint, tr bool, w int) int {
	best := 1 << 30
	try := func(x v128) {
		if m := linLane(sh, x, tr).wt(); m < best {
			best = m
		}
	}
	x0 := unit(0)
	switch w {
	case 1:
		try(x0)
	case 2:
		for a := 1; a < 128; a++ {
			try(x0.xor(unit(a)))
		}
	case 3:
		for a := 1; a < 128; a++ {
			for b := a + 1; b < 128; b++ {
				try(x0.xor(unit(a)).xor(unit(b)))
			}
		}
	case 4:
		for a := 1; a < 128; a++ {
			for b := a + 1; b < 128; b++ {
				for c := b + 1; c < 128; c++ {
					try(x0.xor(unit(a)).xor(unit(b)).xor(unit(c)))
				}
			}
		}
	}
	return best
}

func cmdBranch() {
	hdr("bobot minimum L(x) menurut bobot x (enumerasi lengkap; rotasi menjamin satu bit boleh di posisi 0)")
	sh := xueue.Shifts()
	fmt.Println(" operator  lane | min bobot L(x) untuk bobot x = 1, 2, 3, 4")
	overall := 1 << 30
	for _, tr := range []bool{false, true} {
		name := "L  "
		if tr {
			name = "L^T"
		}
		for i := 0; i < 4; i++ {
			fmt.Printf("   %s      %d   |", name, i)
			for w := 1; w <= 4; w++ {
				m := minImage(sh[i], tr, w)
				if m < overall {
					overall = m
				}
				fmt.Printf(" %3d", m)
			}
			fmt.Println()
		}
	}
	fmt.Printf("minimum keseluruhan untuk bobot x <= 4: %d\n", overall)
	if overall >= 5 {
		fmt.Println("=> TERBUKTI (enumerasi di atas + argumen kasus): setiap jalur diferensial maupun linear 2 ronde punya >= 6 S-box aktif.")
		fmt.Println("   Kasus A: ronde pertama punya >= 5 kolom aktif => total >= 5 + 1.")
		fmt.Println("   Kasus B: <= 4 kolom aktif => tiap lane berbobot <= 4, dan citra lane yang tidak nol berbobot >= 5,")
		fmt.Println("            jadi ronde berikutnya punya >= 5 kolom aktif (bit satu lane selalu di kolom berbeda) => total >= 1 + 5.")
		fmt.Println("   Untuk jalur linear argumennya sama dengan arah dibalik (topeng merambat lewat L^T).")
		fmt.Println("   (sama dengan hasil SAT di analyze.py: minimum 2 ronde = 6, dan jalur dengan 6 memang ada)")
	}
}

func main() {
	n := flag.Int("n", 2048, "sampel per pasangan bit (avalanche)")
	d := flag.Int("d", 24, "dimensi kubus (cube)")
	nb := flag.Int("nb", 18, "bit counter (bias)")
	t := flag.Int("t", 20, "jumlah percobaan (birthday)")
	rs := flag.String("r", "", "daftar ronde, pisah koma (default tergantung perintah)")
	kflag := flag.Int("k", 5, "bobot lane eksak sampai K (bound); K=6 lebih ketat tapi jauh lebih lama")
	rmax := flag.Int("rmax", 24, "jumlah ronde maksimum (bound)")
	ncd := flag.Int("ncd", 16, "dimensi kubus nonce (noncecube)")
	nck := flag.Int("nck", 4, "jumlah key acak (noncecube)")
	ctn := flag.Int("ct", 400000, "jumlah pengukuran per target (ct)")
	ngTarget := flag.String("target", "ae2", "neuralgen: speck | ae2 | ae2inv | perm")
	ngN := flag.Int("samples", 100000, "neuralgen: jumlah sampel")
	ngDiff := flag.Int("diff", 0, "neuralgen: posisi bit beda pada nonce (ae2) atau state (perm)")
	ngDiff2 := flag.Int("diff2", -1, "neuralgen: bit beda kedua (ae2/ae2inv), -1 = tidak ada")
	ngSeed := flag.Uint64("seed", 1, "neuralgen: benih acak (bedakan data latih dan uji)")
	dlConf := flag.String("confirm", "", "dlscan: uji ulang satu hipotesis beda,i,j (j = -1 untuk satu bit)")
	dlPairs := flag.Bool("pairs", true, "dlscan: uji juga paritas setiap pasangan bit keluaran (topeng 2 bit)")
	ngOut := flag.String("o", "data.bin", "neuralgen: berkas keluaran")
	flag.Parse()
	def := func(s string) []int {
		if *rs != "" {
			return parseRounds(*rs)
		}
		return parseRounds(s)
	}
	cmd := flag.Arg(0)
	switch cmd {
	case "avalanche":
		cmdAvalanche(*n, def("1,2,3,4,5,6,7,8,10,12,16,24"))
	case "cube":
		cmdCube(*d, def("1,2,3,4,5,6,7,8"))
	case "bias":
		cmdBias(*nb, def("1,2,3,4,5,6,7,8,10,12,16,24"))
	case "birthday":
		cmdBirthday(*t)
	case "stream":
		cmdStream()
	case "branch":
		cmdBranch()
	case "ct":
		cmdCT(*ctn)
	case "bound":
		cmdBound(*kflag, *rmax)
	case "noncecube":
		rr := []int{1, 2, 3, 4, 5, 6}
		if *rs != "" {
			rr = parseRounds(*rs)
		}
		cmdNonceCube(*ncd, *nck, rr)
	case "neuralgen":
		rr := 4
		if *rs != "" {
			rr = parseRounds(*rs)[0]
		}
		cmdNeuralGen2(*ngTarget, rr, *ngN, *ngDiff, *ngDiff2, *ngSeed, *ngOut)
	case "dlscan":
		rr := []int{4, 5, 6}
		if *rs != "" {
			rr = parseRounds(*rs)
		}
		if *dlConf != "" {
			var d, i, j int
			if _, err := fmt.Sscanf(*dlConf, "%d,%d,%d", &d, &i, &j); err != nil {
				fmt.Fprintln(os.Stderr, "-confirm beda,i,j")
				os.Exit(2)
			}
			cmdDLConfirm(*ngTarget, rr[0], d, i, j, *ngN, *ngSeed)
			return
		}
		cmdDLScan(*ngTarget, rr, *ngN, *dlPairs, *ngSeed)
	case "all":
		cmdBranch()
		cmdBound(*kflag, *rmax)
		t0 := time.Now()
		cmdAvalanche(*n, def("1,2,3,4,5,6,7,8,10,12,16,24"))
		cmdCube(*d, def("1,2,3,4,5,6,7,8"))
		cmdBias(*nb, def("1,2,3,4,5,6,7,8,10,12,16,24"))
		cmdBirthday(*t)
		cmdStream()
		cmdCT(*ctn)
		fmt.Printf("\nselesai dalam %.0f dtk\n", time.Since(t0).Seconds())
	default:
		fmt.Fprintln(os.Stderr, "pakai: nolanalyze [-n N] [-d D] [-nb B] [-t T] [-r R,R,...] avalanche|cube|bias|birthday|stream|branch|bound|noncecube|ct|neuralgen|all")
		os.Exit(2)
	}
}
