package xueue

// BLAKE2b (RFC 7693) dan Argon2id (RFC 9106, versi 0x13) dalam Go murni, supaya mode standar XUE3 tetap tanpa
// dependensi. Diuji dengan vektor resmi kedua RFC dan dibandingkan dengan argon2-cffi (referensi Python).

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"runtime"
	"sync"
)

// ---------------------------------------------------------------- BLAKE2b (tanpa kunci)

var b2iv = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var b2sigma = [12][16]byte{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

func b2compress(h *[8]uint64, blk []byte, t uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(blk[8*i:])
	}
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], b2iv[:])
	v[12] ^= t
	if last {
		v[14] = ^v[14]
	}
	g := func(a, b, c, d int, x, y uint64) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for r := 0; r < 12; r++ {
		s := &b2sigma[r]
		g(0, 4, 8, 12, m[s[0]], m[s[1]])
		g(1, 5, 9, 13, m[s[2]], m[s[3]])
		g(2, 6, 10, 14, m[s[4]], m[s[5]])
		g(3, 7, 11, 15, m[s[6]], m[s[7]])
		g(0, 5, 10, 15, m[s[8]], m[s[9]])
		g(1, 6, 11, 12, m[s[10]], m[s[11]])
		g(2, 7, 8, 13, m[s[12]], m[s[13]])
		g(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := 0; i < 8; i++ {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// blake2b menghitung BLAKE2b tanpa kunci dengan keluaran outLen byte (1..64) atas gabungan parts.
func blake2b(outLen int, parts ...[]byte) []byte {
	if outLen < 1 || outLen > 64 {
		panic("xueue: panjang BLAKE2b 1..64")
	}
	h := b2iv
	h[0] ^= 0x01010000 ^ uint64(outLen)
	var buf [128]byte
	n := 0
	var t uint64
	for _, p := range parts {
		for len(p) > 0 {
			if n == 128 { // blok penuh dan masih ada data: bukan blok terakhir
				t += 128
				b2compress(&h, buf[:], t, false)
				n = 0
			}
			c := copy(buf[n:], p)
			n += c
			p = p[c:]
		}
	}
	t += uint64(n)
	for i := n; i < 128; i++ {
		buf[i] = 0
	}
	b2compress(&h, buf[:], t, true)
	out := make([]byte, 64)
	for i := range h {
		binary.LittleEndian.PutUint64(out[8*i:], h[i])
	}
	return out[:outLen]
}

// ---------------------------------------------------------------- Argon2id

const (
	argonBlockWords = 128
	argonVersion    = 0x13
	argonTypeID     = 2
	argonSync       = 4
)

type argonBlock [argonBlockWords]uint64

func le32(x int) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(x))
	return b[:]
}

// hPrime adalah fungsi hash panjang-variabel H' di RFC 9106 bagian 3.3.
func hPrime(outLen int, x ...[]byte) []byte {
	in := append([][]byte{le32(outLen)}, x...)
	if outLen <= 64 {
		return blake2b(outLen, in...)
	}
	r := (outLen+31)/32 - 2
	out := make([]byte, 0, outLen)
	v := blake2b(64, in...)
	out = append(out, v[:32]...)
	for i := 2; i <= r; i++ {
		v = blake2b(64, v)
		out = append(out, v[:32]...)
	}
	return append(out, blake2b(outLen-32*r, v)...)
}

func blamka(a, b uint64) uint64 {
	return a + b + 2*uint64(uint32(a))*uint64(uint32(b))
}

func argonGB(v *argonBlock, a, b, c, d int) {
	v[a] = blamka(v[a], v[b])
	v[d] = bits.RotateLeft64(v[d]^v[a], -32)
	v[c] = blamka(v[c], v[d])
	v[b] = bits.RotateLeft64(v[b]^v[c], -24)
	v[a] = blamka(v[a], v[b])
	v[d] = bits.RotateLeft64(v[d]^v[a], -16)
	v[c] = blamka(v[c], v[d])
	v[b] = bits.RotateLeft64(v[b]^v[c], -63)
}

// argonP menerapkan permutasi P pada 16 kata dengan indeks idx di dalam blok.
func argonP(v *argonBlock, idx *[16]int) {
	argonGB(v, idx[0], idx[4], idx[8], idx[12])
	argonGB(v, idx[1], idx[5], idx[9], idx[13])
	argonGB(v, idx[2], idx[6], idx[10], idx[14])
	argonGB(v, idx[3], idx[7], idx[11], idx[15])
	argonGB(v, idx[0], idx[5], idx[10], idx[15])
	argonGB(v, idx[1], idx[6], idx[11], idx[12])
	argonGB(v, idx[2], idx[7], idx[8], idx[13])
	argonGB(v, idx[3], idx[4], idx[9], idx[14])
}

var argonRowIdx, argonColIdx [8][16]int

func init() {
	for i := 0; i < 8; i++ {
		for k := 0; k < 16; k++ {
			argonRowIdx[i][k] = 16*i + k
		}
		for k := 0; k < 8; k++ {
			argonColIdx[i][2*k] = 16*k + 2*i
			argonColIdx[i][2*k+1] = 16*k + 2*i + 1
		}
	}
}

// argonG: G(X, Y) = P_kolom(P_baris(X ^ Y)) ^ X ^ Y. Bila xor, hasil di-XOR ke dst (Argon2 v1.3, putaran > 0).
func argonG(dst, x, y *argonBlock, xor bool) {
	var r, q argonBlock
	for i := range r {
		r[i] = x[i] ^ y[i]
	}
	q = r
	for i := 0; i < 8; i++ {
		argonP(&q, &argonRowIdx[i])
	}
	for i := 0; i < 8; i++ {
		argonP(&q, &argonColIdx[i])
	}
	if xor {
		for i := range dst {
			dst[i] ^= q[i] ^ r[i]
		}
	} else {
		for i := range dst {
			dst[i] = q[i] ^ r[i]
		}
	}
}

func (b *argonBlock) load(p []byte) {
	for i := range b {
		b[i] = binary.LittleEndian.Uint64(p[8*i:])
	}
}

func (b *argonBlock) bytes() []byte {
	out := make([]byte, 1024)
	for i := range b {
		binary.LittleEndian.PutUint64(out[8*i:], b[i])
	}
	return out
}

// Argon2Params: parameter Argon2id (RFC 9106). MemoryKiB dibulatkan ke bawah ke kelipatan 4*Parallelism.
type Argon2Params struct {
	Time        uint32 // jumlah putaran, >= 1
	MemoryKiB   uint32 // memori dalam KiB, >= 8*Parallelism
	Parallelism uint8  // jalur, >= 1
}

// DefaultArgon2Params: pilihan kedua yang direkomendasikan RFC 9106 bagian 4 (t=3, 64 MiB, p=4).
var DefaultArgon2Params = Argon2Params{Time: 3, MemoryKiB: 64 * 1024, Parallelism: 4}

var errArgon = errors.New("xueue: parameter Argon2id tidak sah")

// Argon2id menghitung tag Argon2id versi 1.3 (RFC 9106). secret dan ad boleh nil.
func Argon2id(password, salt, secret, ad []byte, p Argon2Params, tagLen int) ([]byte, error) {
	lanes := int(p.Parallelism)
	if p.Time < 1 || lanes < 1 || int(p.MemoryKiB) < 8*lanes || tagLen < 4 || len(salt) < 8 {
		return nil, errArgon
	}
	var tag []byte
	secretDo(func() { tag = argon2idInner(password, salt, secret, ad, p, tagLen) })
	return tag, nil
}

func argon2idInner(password, salt, secret, ad []byte, p Argon2Params, tagLen int) []byte {
	lanes := int(p.Parallelism)
	t := int(p.Time)
	mPrime := int(p.MemoryKiB) / (argonSync * lanes) * (argonSync * lanes)
	q := mPrime / lanes
	segLen := q / argonSync
	h0 := blake2b(64, le32(lanes), le32(tagLen), le32(int(p.MemoryKiB)), le32(t), le32(argonVersion), le32(argonTypeID),
		le32(len(password)), password, le32(len(salt)), salt, le32(len(secret)), secret, le32(len(ad)), ad)
	B := make([]argonBlock, mPrime)
	defer func() {
		for i := range B {
			B[i] = argonBlock{}
		}
		wipeBytes(h0)
	}()
	for l := 0; l < lanes; l++ {
		for j := 0; j < 2; j++ {
			blk := hPrime(1024, h0, le32(j), le32(l))
			B[l*q+j].load(blk)
			wipeBytes(blk)
		}
	}
	for pass := 0; pass < t; pass++ {
		for s := 0; s < argonSync; s++ {
			var wg sync.WaitGroup
			sem := make(chan struct{}, runtime.GOMAXPROCS(0))
			for l := 0; l < lanes; l++ {
				wg.Add(1)
				sem <- struct{}{}
				go func(l int) {
					defer wg.Done()
					defer func() { <-sem }()
					argonSegment(B, pass, s, l, lanes, q, segLen, mPrime, t)
				}(l)
			}
			wg.Wait()
		}
	}
	c := B[q-1]
	for l := 1; l < lanes; l++ {
		x := &B[l*q+q-1]
		for i := range c {
			c[i] ^= x[i]
		}
	}
	cb := c.bytes()
	tag := hPrime(tagLen, cb)
	wipeBytes(cb)
	return tag
}

func argonSegment(B []argonBlock, pass, s, l, lanes, q, segLen, mPrime, t int) {
	indep := pass == 0 && s < 2 // Argon2id: separuh pertama putaran pertama tidak bergantung data
	var addr, zero, input argonBlock
	if indep {
		input[0], input[1], input[2] = uint64(pass), uint64(l), uint64(s)
		input[3], input[4], input[5] = uint64(mPrime), uint64(t), argonTypeID
	}
	nextAddr := func() {
		input[6]++
		argonG(&addr, &zero, &input, false)
		argonG(&addr, &zero, &addr, false)
	}
	start := 0
	if pass == 0 && s == 0 {
		start = 2
	}
	if indep && start != 0 {
		nextAddr()
	}
	for j := start; j < segLen; j++ {
		col := s*segLen + j
		cur := l*q + col
		prev := cur - 1
		if col == 0 {
			prev = l*q + q - 1
		}
		var rnd uint64
		if indep {
			if j%argonBlockWords == 0 {
				nextAddr()
			}
			rnd = addr[j%argonBlockWords]
		} else {
			rnd = B[prev][0]
		}
		j1, j2 := rnd&0xffffffff, rnd>>32
		refLane := int(j2 % uint64(lanes))
		if pass == 0 && s == 0 {
			refLane = l
		}
		var w int
		switch {
		case pass == 0 && refLane == l:
			w = s*segLen + j - 1
		case pass == 0:
			w = s * segLen
			if j == 0 {
				w--
			}
		case refLane == l:
			w = q - segLen + j - 1
		default:
			w = q - segLen
			if j == 0 {
				w--
			}
		}
		x := (j1 * j1) >> 32
		y := (uint64(w) * x) >> 32
		zz := uint64(w) - 1 - y
		startPos := 0
		if pass != 0 && s != argonSync-1 {
			startPos = (s + 1) * segLen
		}
		ref := refLane*q + int((uint64(startPos)+zz)%uint64(q))
		argonG(&B[cur], &B[prev], &B[ref], pass > 0)
	}
}
