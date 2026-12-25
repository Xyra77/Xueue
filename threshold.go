package xueue

// XTH1: file ambang k-dari-n. Kunci file dipecah dengan Shamir (GF(2^8)) menjadi n bagian; tiap bagian dibungkus
// untuk satu penerima (X25519 + ML-KEM-768, penggabung SHA3-256 seperti XRC3). Satu penerima sendirian tidak bisa
// membuka file; k penerima harus menyumbang bagiannya. Bagian dikirim ke "penggabung" terenkripsi untuk kunci
// publiknya (file XRC3 biasa) dan terikat ke satu file lewat FileID.
//
//   header  = "XTH1" | 1 | n | k | 0
//   stanza  = ep (32) | ct ML-KEM (1088) | AES-256-GCM(kek, 0^12, idx || bagian (32), "XTH1/wrap" | k | n)
//   isi     = XUE3 berkunci (kunci = kunci file), AD tambahan = header + semua stanza
//   FileID  = SHA3-256("XTH1/id" || header + semua stanza)

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"io"
	"sort"
)

const (
	thWrapLen = 1 + 32 + 16 // GCM: indeks + bagian + tag 16
	thStanza  = 32 + 1088 + thWrapLen
	shMagic   = "XSH1"
)

var (
	// ErrNotEnoughShares: bagian yang terkumpul kurang dari ambang k.
	ErrNotEnoughShares = errors.New("xueue: bagian kurang dari ambang")
	// ErrShareMismatch: bagian milik file lain, ganda, atau rusak.
	ErrShareMismatch = errors.New("xueue: bagian tidak cocok dengan file ini (file lain, ganda, atau rusak)")
)

// Share: satu bagian kunci file XTH1.
type Share struct {
	FileID [32]byte
	K, N   int
	Index  int // 1..N
	Value  [32]byte
}

// Wipe menghapus nilai bagian dari memori.
func (s *Share) Wipe() { wipeBytes(s.Value[:]) }

// ---- GF(2^8) dengan polinom AES (x^8+x^4+x^3+x+1), tanpa tabel (waktu konstan)

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= -(b & 1) & a
		hi := -(a >> 7)
		a = a<<1 ^ hi&0x1b
		b >>= 1
	}
	return p
}

func gfInv(a byte) byte { // a^254
	r := byte(1)
	for i := 0; i < 7; i++ {
		a = gfMul(a, a)
		r = gfMul(r, a)
	}
	return r
}

// shamirSplit memecah secret menjadi n bagian (x = 1..n) dengan ambang k.
func shamirSplit(secret []byte, k, n int) ([][]byte, error) {
	coef := make([]byte, len(secret)*(k-1))
	if _, err := rand.Read(coef); err != nil {
		return nil, err
	}
	defer wipeBytes(coef)
	out := make([][]byte, n)
	for i := range out {
		x := byte(i + 1)
		y := make([]byte, len(secret))
		for j, s := range secret {
			// Horner: s + c1 x + ... + c_{k-1} x^{k-1}
			var acc byte
			for d := k - 2; d >= 0; d-- {
				acc = gfMul(acc, x) ^ coef[j*(k-1)+d]
			}
			y[j] = gfMul(acc, x) ^ s
		}
		out[i] = y
	}
	return out, nil
}

// shamirCombine: interpolasi Lagrange di x = 0. xs harus berbeda dan bukan nol.
func shamirCombine(xs []byte, ys [][]byte) []byte {
	out := make([]byte, len(ys[0]))
	for i, xi := range xs {
		num, den := byte(1), byte(1)
		for j, xj := range xs {
			if i != j {
				num = gfMul(num, xj)
				den = gfMul(den, xi^xj)
			}
		}
		l := gfMul(num, gfInv(den))
		for b := range out {
			out[b] ^= gfMul(ys[i][b], l)
		}
	}
	return out
}

func wipeMany(bs ...[]byte) {
	for _, b := range bs {
		wipeBytes(b)
	}
}

func thWrapAD(k, n int) []byte {
	return []byte{'X', 'T', 'H', '1', '/', 'w', 'r', 'a', 'p', byte(k), byte(n)}
}

func thFileID(hdr []byte) (id [32]byte) {
	return sha3.Sum256(cat([]byte("XTH1/id"), hdr))
}

// NewThresholdWriter: XTH1 untuk n penerima (2..64) dengan ambang k (2..n).
func NewThresholdWriter(w io.Writer, to []*RecipientPublicKey, k int, opts *StdOptions) (*StdWriter, error) {
	n := len(to)
	if n < 2 || n > 64 || k < 2 || k > n {
		return nil, errors.New("xueue: ambang butuh 2..64 penerima dan 2 <= k <= n")
	}
	fk := make([]byte, 32)
	if _, err := rand.Read(fk); err != nil {
		return nil, err
	}
	defer wipeBytes(fk)
	shares, err := shamirSplit(fk, k, n)
	if err != nil {
		return nil, err
	}
	hdr := []byte{'X', 'T', 'H', '1', 1, byte(n), byte(k), 0}
	for i, r := range to {
		e, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ssX, err := e.ECDH(r.x)
		if err != nil {
			return nil, err
		}
		ssM, ct := r.m.Encapsulate()
		ep := e.PublicKey().Bytes()
		kek := rc3KEK(ssM, ssX, ep, r.x.Bytes())
		pt := cat([]byte{byte(i + 1)}, shares[i])
		wrap := aesGCMRaw(kek).Seal(nil, make([]byte, 12), pt, thWrapAD(k, n))
		wipeMany(ssM, ssX, kek, pt, shares[i])
		hdr = append(hdr, cat(ep, ct, wrap)...)
	}
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	salt, err := randSalt()
	if err != nil {
		return nil, err
	}
	return newStdWriter(w, fk, salt, opts.get(), 0, Argon2Params{}, hdr)
}

func readThHeader(br io.Reader) ([]byte, int, int, error) {
	h := make([]byte, 8)
	if _, err := io.ReadFull(br, h); err != nil || string(h[:4]) != "XTH1" || h[4] != 1 || h[7] != 0 {
		return nil, 0, 0, errStdFormat
	}
	n, k := int(h[5]), int(h[6])
	if n < 2 || n > 64 || k < 2 || k > n {
		return nil, 0, 0, errStdFormat
	}
	st := make([]byte, n*thStanza)
	if _, err := io.ReadFull(br, st); err != nil {
		return nil, 0, 0, errStdFormat
	}
	return cat(h, st), n, k, nil
}

// ThresholdShare membaca header XTH1 dan membuka bagian milik pemegang kunci sk (ErrNotRecipient bila tidak ada).
func ThresholdShare(r io.Reader, sk *RecipientPrivateKey) (*Share, error) {
	hdr, n, k, err := readThHeader(r)
	if err != nil {
		return nil, err
	}
	pkx := sk.x.PublicKey().Bytes()
	for i := 0; i < n; i++ {
		s := hdr[8+i*thStanza:]
		ep, ct, wrap := s[:32], s[32:1120], s[1120:thStanza]
		epk, err := ecdh.X25519().NewPublicKey(ep)
		if err != nil {
			continue
		}
		ssX, err := sk.x.ECDH(epk)
		if err != nil {
			continue
		}
		ssM, err := sk.m.Decapsulate(ct)
		if err != nil {
			continue
		}
		kek := rc3KEK(ssM, ssX, ep, pkx)
		p, err := aesGCMRaw(kek).Open(nil, make([]byte, 12), wrap, thWrapAD(k, n))
		wipeMany(ssM, ssX, kek)
		if err != nil {
			continue
		}
		if int(p[0]) != i+1 {
			wipeBytes(p)
			return nil, ErrShareMismatch
		}
		sh := &Share{FileID: thFileID(hdr), K: k, N: n, Index: int(p[0])}
		copy(sh.Value[:], p[1:])
		wipeBytes(p)
		return sh, nil
	}
	return nil, ErrNotRecipient
}

// Seal membungkus bagian untuk kunci publik penggabung (hasilnya file XRC3 biasa berisi "XSH1"...).
func (s *Share) Seal(to *RecipientPublicKey) ([]byte, error) {
	var buf bytes.Buffer
	w, err := NewStdRecipientWriter(&buf, []*RecipientPublicKey{to}, nil)
	if err != nil {
		return nil, err
	}
	pt := cat([]byte(shMagic), s.FileID[:], []byte{byte(s.K), byte(s.N), byte(s.Index)}, s.Value[:])
	defer wipeBytes(pt)
	if _, err := w.Write(pt); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// OpenShare membuka bagian yang dibungkus untuk penggabung.
func OpenShare(b []byte, sk *RecipientPrivateKey) (*Share, error) {
	r, err := NewStdRecipientReader(bytes.NewReader(b), sk, nil)
	if err != nil {
		return nil, err
	}
	pt, err := io.ReadAll(io.LimitReader(r, 256))
	if err != nil {
		return nil, err
	}
	defer wipeBytes(pt)
	if len(pt) != 4+32+3+32 || string(pt[:4]) != shMagic {
		return nil, ErrShareMismatch
	}
	s := &Share{K: int(pt[36]), N: int(pt[37]), Index: int(pt[38])}
	copy(s.FileID[:], pt[4:36])
	copy(s.Value[:], pt[39:])
	if s.Index < 1 || s.Index > s.N {
		return nil, ErrShareMismatch
	}
	return s, nil
}

// ThresholdReader: pembaca isi XTH1. BadShares melaporkan indeks bagian yang terbukti palsu.
type ThresholdReader struct {
	*StdReader
	bad []int
}

// BadShares: indeks (1..n) bagian yang tidak cocok dengan polinom yang benar, atau nil.
func (t *ThresholdReader) BadShares() []int { return t.bad }

// thMaxSubsets membatasi percobaan subset saat ada bagian palsu (C(m, k) bisa besar).
const thMaxSubsets = 20000

// shamirEval: nilai polinom yang melewati (xs, ys) di titik x (interpolasi Lagrange).
func shamirEval(xs []byte, ys [][]byte, x byte) []byte {
	out := make([]byte, len(ys[0]))
	for i, xi := range xs {
		num, den := byte(1), byte(1)
		for j, xj := range xs {
			if i != j {
				num = gfMul(num, x^xj)
				den = gfMul(den, xi^xj)
			}
		}
		l := gfMul(num, gfInv(den))
		for b := range out {
			out[b] ^= gfMul(ys[i][b], l)
		}
	}
	return out
}

// NewThresholdReader membuka XTH1 dengan bagian-bagian (minimal k, dari file yang sama, indeks berbeda).
// Bila ada bagian palsu dan bagian jujur yang tersedia tetap >= k, subset lain dicoba sampai key commitment
// XUE3 cocok, lalu bagian palsu dilaporkan lewat BadShares. Bila tidak ada subset yang cocok: ErrWrongKey.
func NewThresholdReader(r io.Reader, shares []*Share, opts *StdOptions) (*ThresholdReader, error) {
	br := bufioOf(r)
	hdr, n, k, err := readThHeader(br)
	if err != nil {
		return nil, err
	}
	id := thFileID(hdr)
	seen := map[int]bool{}
	var xs []byte
	var ys [][]byte
	for _, s := range shares {
		if s == nil || s.FileID != id || s.K != k || s.N != n || s.Index < 1 || s.Index > n || seen[s.Index] {
			return nil, ErrShareMismatch
		}
		seen[s.Index] = true
		xs = append(xs, byte(s.Index))
		ys = append(ys, s.Value[:])
	}
	if len(xs) < k {
		return nil, ErrNotEnoughShares
	}
	inner, err := br.Peek(stdHdrLen)
	if err != nil {
		return nil, errStdFormat
	}
	h16, salt, commit := inner[:16], inner[16:48], inner[48:80]
	// coba subset k bagian (urutan leksikografis) sampai commitment cocok
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	var found []int
	var fk []byte
	for tries := 0; tries < thMaxSubsets; tries++ {
		sx, sy := make([]byte, k), make([][]byte, k)
		for i, j := range idx {
			sx[i], sy[i] = xs[j], ys[j]
		}
		cand := shamirCombine(sx, sy)
		kk := deriveStd(cand, h16, salt, h16[7]&stdFXue != 0)
		ok := subtle.ConstantTimeCompare(kk.commit, commit) == 1
		wipeMany(kk.k, kk.kx)
		if ok {
			found, fk = append([]int(nil), idx...), cand
			break
		}
		wipeBytes(cand)
		// subset berikutnya
		i := k - 1
		for i >= 0 && idx[i] == len(xs)-k+i {
			i--
		}
		if i < 0 {
			break
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
	if fk == nil {
		return nil, ErrWrongKey
	}
	defer wipeBytes(fk)
	// bagian di luar subset yang benar: palsu bila tidak berada di polinom yang sama
	in := map[int]bool{}
	sx, sy := make([]byte, k), make([][]byte, k)
	for i, j := range found {
		in[j] = true
		sx[i], sy[i] = xs[j], ys[j]
	}
	var bad []int
	for j := range xs {
		if !in[j] {
			v := shamirEval(sx, sy, xs[j])
			if subtle.ConstantTimeCompare(v, ys[j]) != 1 {
				bad = append(bad, int(xs[j]))
			}
			wipeBytes(v)
		}
	}
	sort.Ints(bad)
	sr, err := openStd(br, opts, func(h16, _ []byte) ([]byte, error) {
		if h16[7]&stdFPw != 0 {
			return nil, errStdFormat
		}
		return append([]byte(nil), fk...), nil
	}, hdr)
	if err != nil {
		return nil, err
	}
	return &ThresholdReader{StdReader: sr, bad: bad}, nil
}
