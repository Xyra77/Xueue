package xueue

import (
	"encoding/binary"
	"errors"
	"hash"
)

const (
	algXOF = 0x58 // 'X'
	algMAC = 0x4D // 'M'

	// MACKeySize: panjang key XUE-MAC, dalam byte.
	MACKeySize = 32
)

// XOF adalah XUE-XOF: sponge yang sama dengan XUE-H (IV berbeda) dengan keluaran sepanjang apa pun.
// Tulis masukan dengan Write, lalu baca keluaran dengan Read. Read pertama menutup fase serap;
// Write sesudahnya panic. Beberapa Read berturutan sama dengan satu keluaran panjang.
type XOF struct {
	d       digest
	out     [Rate]byte
	outPos  int
	reading bool
}

// NewXOF membuat XUE-XOF baru.
func NewXOF() *XOF {
	x := new(XOF)
	x.Reset()
	return x
}

// Reset mengembalikan XOF ke keadaan awal (fase serap, tanpa masukan).
func (x *XOF) Reset() {
	x.d.init(0, Rounds)
	x.d.iv = ivState(algXOF, Rounds, 0, 0, 0)
	x.d.s = x.d.iv
	x.reading = false
	x.outPos = 0
}

// Write menyerap p. Tidak pernah gagal; panic bila Read sudah dipanggil.
func (x *XOF) Write(p []byte) (int, error) {
	if x.reading {
		panic("xueue: XOF.Write setelah Read")
	}
	return x.d.Write(p)
}

// Read mengisi p dengan keluaran berikutnya. Selalu mengisi penuh dan tidak pernah gagal.
func (x *XOF) Read(p []byte) (int, error) {
	if !x.reading {
		var blk [Rate]byte
		copy(blk[:], x.d.buf[:x.d.n])
		blk[x.d.n] = 0x80
		x.d.absorb(blk[:])
		x.d.s.rateBytes(x.out[:])
		x.reading = true
	}
	n := len(p)
	for len(p) > 0 {
		if x.outPos == Rate {
			x.d.s.Permute(x.d.rounds)
			x.d.s.rateBytes(x.out[:])
			x.outPos = 0
		}
		c := copy(p, x.out[x.outPos:])
		x.outPos += c
		p = p[c:]
	}
	return n, nil
}

// mac mengimplementasikan hash.Hash untuk XUE-MAC (sponge berkunci; key di capacity).
type mac struct{ digest }

var errMACKey = errors.New("xueue: key MAC harus 32 byte")

// NewMAC membuat XUE-MAC dengan key 32 byte dan tag size byte (1..255). Bandingkan tag dengan
// crypto/subtle.ConstantTimeCompare atau hmac.Equal, jangan bytes.Equal.
func NewMAC(key []byte, size int) (hash.Hash, error) {
	if len(key) != MACKeySize {
		return nil, errMACKey
	}
	if size < 1 || size > MaxHashSize {
		return nil, errHashSize
	}
	return newMACP(pfxXUE, key, size), nil
}

// newMACP: MAC dengan prefix keluarga tertentu (key dan size sudah diperiksa pemanggil).
func newMACP(p prefix, key []byte, size int) *mac {
	m := new(mac)
	m.digest.init(size, Rounds)
	iv := ivStateRate(p, algMAC, Rate, Rounds, byte(size), MACKeySize, 0)
	m.iv = State{} // per elemen: lihat catatan di aead2.start
	m.iv.setIV(iv)
	m.iv[2] = binary.LittleEndian.Uint64(key[0:])
	m.iv[3] = binary.LittleEndian.Uint64(key[8:])
	m.iv[4] = binary.LittleEndian.Uint64(key[16:])
	m.iv[5] = binary.LittleEndian.Uint64(key[24:])
	m.iv.Permute(Rounds) // state setelah key diserap; Reset kembali ke sini
	m.s = m.iv
	return m
}
