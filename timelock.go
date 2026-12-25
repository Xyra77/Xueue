package xueue

// XTL1: file kunci-waktu (puzzle Rivest-Shamir-Wagner 1996). Pembuat memilih N = p*q (RSA 2048 bit) dan t;
// kunci file berasal dari y = x^(2^t) mod N. Pembuat menghitung y seketika lewat phi(N); orang lain harus melakukan
// t kuadrat berurutan yang tidak bisa diparalelkan, jadi file baru terbuka setelah kira-kira t / (kuadrat per detik).
// p dan q dihapus setelah file dibuat: tidak ada kunci, password, atau server yang bisa mempercepat.
//
//   dasar  = "XTL1" | ver | 0 | 0 | 0 | u64be t | N (256 byte) | x (256 byte)        (528 byte)
//   ver 2  = dasar || K (1 byte) || K x SHA3-256("XTL1/cp" || dasar || u64be c_i || y_{c_i})   (titik periksa)
//   kunci  = SHA3-256("XTL1/key" || header || y (256 byte, big-endian))
//   isi    = XUE3 berkunci, AD tambahan = header (dasar + titik periksa)
//
// Titik periksa (versi 2) membuat puzzle palsu atau rusak ketahuan jauh sebelum selesai: hanya pembuat yang tahu
// phi(N) bisa menghitung y_c di titik mana pun tanpa kerja berurutan. Titik pertama ada di t/4096.
//
// Batas jujur: kecepatan kuadrat berbeda antar mesin. Di mesin pengukur, GMP 1,5-1,7x lebih cepat dari kode ini;
// perangkat keras khusus bisa jauh lebih cepat. Waktu buka adalah perkiraan, bukan jam yang presisi.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	tlBytes   = 256
	tlBaseLen = 16 + 2*tlBytes
	tlMaxT    = 1 << 42
	tlBatch   = 4096 // kuadrat per panggilan Exp (Montgomery + assembly di math/big)
	tlStMagic = "XTS1"
)

var (
	// ErrTimeLockStopped: penyelesaian dihentikan sebelum selesai (lanjutkan dengan status tersimpan).
	ErrTimeLockStopped = errors.New("xueue: penyelesaian kunci-waktu dihentikan")
	// ErrTimeLockFake: nilai antara tidak cocok dengan titik periksa; puzzle palsu atau rusak.
	ErrTimeLockFake = errors.New("xueue: puzzle kunci-waktu palsu atau rusak (titik periksa tidak cocok)")
)

// TimeLockPuzzle: header XTL1 yang sudah diurai.
type TimeLockPuzzle struct {
	T      uint64
	N, X   *big.Int
	header []byte
	cps    []uint64   // posisi titik periksa (urut naik)
	cpHash [][32]byte // hash tiap titik periksa
}

// Checkpoints: jumlah titik periksa (0 untuk file versi 1).
func (p *TimeLockPuzzle) Checkpoints() int { return len(p.cps) }

// TimeLockState: posisi penyelesaian (bisa disimpan lalu dilanjutkan).
type TimeLockState struct {
	Done uint64
	Y    *big.Int
}

// tlCheckpoints: posisi titik periksa untuk t: t/4096, t/512, t/64, lalu t*i/32 (i = 1..31).
func tlCheckpoints(t uint64) []uint64 {
	var out []uint64
	add := func(c uint64) {
		if c > 0 && c < t && (len(out) == 0 || c > out[len(out)-1]) {
			out = append(out, c)
		}
	}
	add(t / 4096)
	add(t / 512)
	add(t / 64)
	for i := uint64(1); i < 32; i++ {
		add(t / 32 * i)
	}
	return out
}

func tlCpHash(base []byte, c uint64, y *big.Int) [32]byte {
	b := make([]byte, 8+tlBytes)
	binary.BigEndian.PutUint64(b, c)
	y.FillBytes(b[8:])
	return sha3.Sum256(cat([]byte("XTL1/cp"), base, b))
}

func (p *TimeLockPuzzle) id() [32]byte { return sha3.Sum256(cat([]byte("XTL1/state"), p.header)) }

// MarshalState: "XTS1" || SHA3(header) || u64be Done || y. Terikat ke satu file: status file lain ditolak.
func (p *TimeLockPuzzle) MarshalState(s *TimeLockState) []byte {
	id := p.id()
	b := make([]byte, 4+32+8+tlBytes)
	copy(b, tlStMagic)
	copy(b[4:], id[:])
	binary.BigEndian.PutUint64(b[36:], s.Done)
	s.Y.FillBytes(b[44:])
	return b
}

// UnmarshalTimeLockState kebalikan MarshalState; menolak status milik puzzle lain.
func UnmarshalTimeLockState(b []byte, p *TimeLockPuzzle) (*TimeLockState, error) {
	if len(b) != 4+32+8+tlBytes || string(b[:4]) != tlStMagic {
		return nil, errors.New("xueue: berkas status kunci-waktu rusak atau dari versi lama")
	}
	id := p.id()
	if !bytes.Equal(b[4:36], id[:]) {
		return nil, errors.New("xueue: berkas status kunci-waktu milik file lain")
	}
	s := &TimeLockState{Done: binary.BigEndian.Uint64(b[36:]), Y: new(big.Int).SetBytes(b[44:])}
	if s.Done > p.T || s.Y.Cmp(p.N) >= 0 {
		return nil, errors.New("xueue: berkas status kunci-waktu rusak")
	}
	return s, nil
}

// sqrN: y <- y^(2^k) mod N lewat Exp (Montgomery berassembly di math/big, sekitar 2x lebih cepat dari Mul+Mod).
func sqrN(y *big.Int, k uint64, N *big.Int) {
	if k == 0 {
		return
	}
	y.Exp(y, new(big.Int).Lsh(big.NewInt(1), uint(k)), N)
}

// SquaringsPerSecond mengukur kecepatan kuadrat modulo 2048 bit di mesin ini (cara yang sama dengan Solve).
func SquaringsPerSecond(d time.Duration) float64 {
	n, _ := rand.Prime(rand.Reader, 1024)
	m, _ := rand.Prime(rand.Reader, 1024)
	N := new(big.Int).Mul(n, m)
	y, _ := rand.Int(rand.Reader, N)
	start := time.Now()
	cnt := 0
	for time.Since(start) < d {
		sqrN(y, tlBatch, N)
		cnt += tlBatch
	}
	return float64(cnt) / time.Since(start).Seconds()
}

// GMPFactor: berapa kali lebih cepat GMP 6.3 (perangkat lunak tercepat yang umum) dibanding Solve, diukur pada
// mesin yang sama (RESULTS.txt upgrade 13). Dipakai untuk perkiraan waktu buka bagi penyerang.
const GMPFactor = 1.7 // terukur 1,5-1,7x (dibulatkan ke atas agar perkiraan penyerang tidak terlalu optimis)

// NewTimeLockWriter membuat XTL1 versi 2 (dengan titik periksa) yang butuh t kuadrat berurutan untuk dibuka.
func NewTimeLockWriter(w io.Writer, t uint64, opts *StdOptions) (*StdWriter, error) {
	if t < 1 || t > tlMaxT {
		return nil, errors.New("xueue: t kunci-waktu harus 1..2^42")
	}
	var p, q, N, x *big.Int
	one := big.NewInt(1)
	for {
		var err error
		if p, err = rand.Prime(rand.Reader, 1024); err != nil {
			return nil, err
		}
		if q, err = rand.Prime(rand.Reader, 1024); err != nil {
			return nil, err
		}
		N = new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || N.BitLen() != 2048 {
			continue
		}
		if x, err = rand.Int(rand.Reader, new(big.Int).Sub(N, big.NewInt(3))); err != nil {
			return nil, err
		}
		x.Add(x, big.NewInt(2))
		if new(big.Int).GCD(nil, nil, x, N).Cmp(one) == 0 {
			break
		}
	}
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	base := make([]byte, tlBaseLen)
	copy(base, "XTL1\x02")
	binary.BigEndian.PutUint64(base[8:], t)
	N.FillBytes(base[16 : 16+tlBytes])
	x.FillBytes(base[16+tlBytes:])
	pow := func(c uint64) *big.Int { // x^(2^c) mod N lewat phi(N)
		e := new(big.Int).Exp(big.NewInt(2), new(big.Int).SetUint64(c), phi)
		r := new(big.Int).Exp(x, e, N)
		e.SetInt64(0)
		return r
	}
	cps := tlCheckpoints(t)
	hdr := append(base, byte(len(cps)))
	for _, c := range cps {
		yc := pow(c)
		h := tlCpHash(base, c, yc)
		yc.SetInt64(0)
		hdr = append(hdr, h[:]...)
	}
	y := pow(t)
	// hapus faktor rahasia (big.Int tidak bisa dihapus tuntas dari memori Go; ini upaya terbaik)
	for _, v := range []*big.Int{p, q, phi} {
		v.SetInt64(0)
	}
	key := tlKey(hdr, y)
	y.SetInt64(0)
	defer wipeBytes(key)
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	salt, err := randSalt()
	if err != nil {
		return nil, err
	}
	return newStdWriter(w, key, salt, opts.get(), 0, Argon2Params{}, hdr)
}

func tlKey(hdr []byte, y *big.Int) []byte {
	yb := make([]byte, tlBytes)
	y.FillBytes(yb)
	k := sha3.Sum256(cat([]byte("XTL1/key"), hdr, yb))
	wipeBytes(yb)
	return k[:]
}

// ReadTimeLockPuzzle membaca header XTL1 (versi 1 atau 2). Sisa r adalah isi XUE3 (lanjutkan dengan OpenTimeLock).
func ReadTimeLockPuzzle(r io.Reader) (*TimeLockPuzzle, error) {
	base := make([]byte, tlBaseLen)
	if _, err := io.ReadFull(r, base); err != nil || string(base[:4]) != "XTL1" || base[5]|base[6]|base[7] != 0 {
		return nil, errStdFormat
	}
	ver := base[4]
	if ver != 1 && ver != 2 {
		return nil, errStdFormat
	}
	p := &TimeLockPuzzle{T: binary.BigEndian.Uint64(base[8:]),
		N: new(big.Int).SetBytes(base[16 : 16+tlBytes]), X: new(big.Int).SetBytes(base[16+tlBytes:])}
	if p.T < 1 || p.T > tlMaxT || p.N.BitLen() != 2048 || p.N.Bit(0) == 0 || p.X.Cmp(big.NewInt(2)) < 0 || p.X.Cmp(p.N) >= 0 {
		return nil, errStdFormat
	}
	p.header = base
	if ver == 2 {
		var k [1]byte
		if _, err := io.ReadFull(r, k[:]); err != nil {
			return nil, errStdFormat
		}
		p.cps = tlCheckpoints(p.T)
		if int(k[0]) != len(p.cps) {
			return nil, errStdFormat
		}
		hs := make([]byte, 32*len(p.cps))
		if _, err := io.ReadFull(r, hs); err != nil {
			return nil, errStdFormat
		}
		p.cpHash = make([][32]byte, len(p.cps))
		for i := range p.cpHash {
			copy(p.cpHash[i][:], hs[32*i:])
		}
		p.header = cat(base, k[:], hs)
	}
	return p, nil
}

// Solve melanjutkan kuadrat berurutan dari st (nil = dari awal). progress dipanggil kira-kira tiap detik. Di setiap
// titik periksa nilai antara dicocokkan (ErrTimeLockFake bila palsu). Bila stop ditutup, mengembalikan status
// terakhir dan ErrTimeLockStopped.
func (p *TimeLockPuzzle) Solve(st *TimeLockState, progress func(done, total uint64), stop <-chan struct{}) (*TimeLockState, error) {
	if st == nil {
		st = &TimeLockState{Y: new(big.Int).Set(p.X)}
	}
	y := new(big.Int).Set(st.Y)
	done := st.Done
	last := time.Now()
	base := p.header[:tlBaseLen]
	ci := 0
	for ci < len(p.cps) && p.cps[ci] <= done {
		ci++
	}
	for done < p.T {
		n := min(p.T-done, tlBatch)
		if ci < len(p.cps) && done+n > p.cps[ci] {
			n = p.cps[ci] - done
		}
		sqrN(y, n, p.N)
		done += n
		if ci < len(p.cps) && done == p.cps[ci] {
			if tlCpHash(base, done, y) != p.cpHash[ci] {
				return &TimeLockState{Done: done, Y: y}, fmt.Errorf("%w, ketahuan di %d dari %d kuadrat (%.3f%%)",
					ErrTimeLockFake, done, p.T, 100*float64(done)/float64(p.T))
			}
			ci++
		}
		if time.Since(last) >= time.Second {
			last = time.Now()
			if progress != nil {
				progress(done, p.T)
			}
			select {
			case <-stop:
				return &TimeLockState{Done: done, Y: y}, ErrTimeLockStopped
			default:
			}
		}
	}
	if progress != nil {
		progress(done, p.T)
	}
	return &TimeLockState{Done: done, Y: y}, nil
}

// OpenTimeLock membuka isi XUE3 setelah puzzle selesai (st.Done == p.T).
func (p *TimeLockPuzzle) OpenTimeLock(r io.Reader, st *TimeLockState, opts *StdOptions) (*StdReader, error) {
	if st == nil || st.Done != p.T {
		return nil, errors.New("xueue: puzzle kunci-waktu belum selesai")
	}
	key := tlKey(p.header, st.Y)
	return openStd(r, opts, func(h16, _ []byte) ([]byte, error) {
		if h16[7]&stdFPw != 0 {
			return nil, errStdFormat
		}
		return key, nil
	}, p.header)
}
