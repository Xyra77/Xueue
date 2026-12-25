package nol

import (
	"encoding/binary"
	"errors"
	"hash"
)

const (
	algHash = 0x48 // 'H'
	algAEAD = 0x41 // 'A'

	// DefaultHashSize: panjang digest default NOL-H, dalam byte (384 bit).
	DefaultHashSize = 48
	// MaxHashSize: panjang digest maksimum yang bisa diminta.
	MaxHashSize = 255
)

var (
	errRounds   = errors.New("nol: jumlah ronde harus 1..64")
	errHashSize = errors.New("nol: panjang digest harus 1..255 byte")
)

// ivState membentuk state awal: lane 0 berisi IV yang menyandikan parameter, lainnya nol.
// Byte IV: "NOL", versi=1, alg, rate, ronde, p1, p2, p3, sisanya nol.
func ivState(alg byte, rounds int, p1, p2, p3 byte) State {
	return ivStateRate(alg, Rate, rounds, p1, p2, p3)
}

// ivStateRate sama dengan ivState dengan rate (byte) yang ditulis ke IV bisa diatur (NOL-AE2: 32).
func ivStateRate(alg, rate byte, rounds int, p1, p2, p3 byte) State {
	var b [16]byte
	copy(b[:], "NOL")
	b[3], b[4], b[5], b[6], b[7], b[8], b[9] = 1, alg, rate, byte(rounds), p1, p2, p3
	var s State
	s[0] = binary.LittleEndian.Uint64(b[0:8])
	s[1] = binary.LittleEndian.Uint64(b[8:16])
	return s
}

// digest mengimplementasikan hash.Hash untuk NOL-H (sponge: rate 128 bit, capacity 384 bit, padding 10*).
type digest struct {
	s, iv  State
	buf    [Rate]byte
	n      int
	size   int
	rounds int
}

func (d *digest) init(size, rounds int) {
	*d = digest{size: size, rounds: rounds}
	d.iv = ivState(algHash, rounds, byte(size), 0, 0)
	d.s = d.iv
}

func newDigest(size, rounds int) *digest {
	d := new(digest)
	d.init(size, rounds)
	return d
}

// NewHash membuat NOL-H dengan panjang digest size byte (1..255).
func NewHash(size int) (hash.Hash, error) { return NewHashRounds(size, Rounds) }

// NewHashRounds sama seperti NewHash tapi jumlah ronde bisa diatur (untuk riset ronde-tereduksi).
func NewHashRounds(size, rounds int) (hash.Hash, error) {
	if size < 1 || size > MaxHashSize {
		return nil, errHashSize
	}
	if err := checkRounds(rounds); err != nil {
		return nil, err
	}
	return newDigest(size, rounds), nil
}

// New mengembalikan NOL-H dengan digest default 48 byte.
func New() hash.Hash { return newDigest(DefaultHashSize, Rounds) }

// Sum384 menghitung NOL-H 384 bit (48 byte) dari data.
func Sum384(data []byte) (out [DefaultHashSize]byte) {
	d := newDigest(DefaultHashSize, Rounds)
	d.Write(data)
	d.sumInto(out[:])
	return
}

// Sum menghitung NOL-H dengan panjang digest size byte.
func Sum(data []byte, size int) ([]byte, error) {
	h, err := NewHash(size)
	if err != nil {
		return nil, err
	}
	h.Write(data)
	return h.Sum(nil), nil
}

func (d *digest) Size() int      { return d.size }
func (d *digest) BlockSize() int { return Rate }

func (d *digest) Reset() {
	d.s = d.iv
	d.n = 0
	d.buf = [Rate]byte{}
}

func (d *digest) absorb(b []byte) {
	d.s.xorRate(b)
	d.s.Permute(d.rounds)
}

func (d *digest) Write(p []byte) (int, error) {
	total := len(p)
	if d.n > 0 {
		c := copy(d.buf[d.n:], p)
		d.n += c
		p = p[c:]
		if d.n < Rate {
			return total, nil
		}
		d.absorb(d.buf[:])
		d.n = 0
	}
	for len(p) >= Rate {
		d.absorb(p[:Rate])
		p = p[Rate:]
	}
	if len(p) > 0 {
		d.n = copy(d.buf[:], p)
	}
	return total, nil
}

// sumInto menulis tepat len(out) byte digest tanpa mengubah state d.
func (d *digest) sumInto(out []byte) {
	c := *d
	var blk [Rate]byte
	copy(blk[:], c.buf[:c.n])
	blk[c.n] = 0x80
	c.absorb(blk[:])
	for len(out) > 0 {
		var b [Rate]byte
		c.s.rateBytes(b[:])
		out = out[copy(out, b[:]):]
		if len(out) > 0 {
			c.s.Permute(c.rounds)
		}
	}
	c.s.wipe()
}

func (d *digest) Sum(in []byte) []byte {
	out := make([]byte, d.size)
	d.sumInto(out)
	return append(in, out...)
}
