package xueue

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	KeySize   = 32 // byte
	NonceSize = 16 // byte
	TagSize   = 32 // byte
)

var errOpen = errors.New("xueue: autentikasi gagal")

// aead mengimplementasikan cipher.AEAD untuk XUE-AE (duplex; key di awal dan akhir).
//
//	lane: [IV | K0 | K1 | nonce] -> P -> lane2 ^= K0, lane3 ^= K1 -> serap AD (pad 10*)
//	      -> lane3 ^= 1 -> enkripsi per blok 16 byte (P di antara blok) ->
//	      lane1 ^= K0, lane2 ^= K1 -> P -> tag = (lane2 ^ K0) || (lane3 ^ K1)
type aead struct {
	k      [4]uint64 // K0 bawah/atas, K1 bawah/atas
	rounds int
	pfx    prefix
}

// NewAEAD membuat XUE-AE dari key 32 byte. Nonce 16 byte TIDAK BOLEH dipakai ulang dengan key yang sama.
func NewAEAD(key []byte) (cipher.AEAD, error) { return NewAEADRounds(key, Rounds) }

// NewAEADRounds sama seperti NewAEAD tapi jumlah ronde bisa diatur (untuk riset ronde-tereduksi).
func NewAEADRounds(key []byte, rounds int) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("xueue: key harus 32 byte")
	}
	if err := checkRounds(rounds); err != nil {
		return nil, err
	}
	return newAEADP(pfxXUE, key, rounds), nil
}

func newAEADP(p prefix, key []byte, rounds int) *aead {
	a := &aead{rounds: rounds, pfx: p}
	for i := range a.k {
		a.k[i] = binary.LittleEndian.Uint64(key[8*i:])
	}
	return a
}

func (a *aead) NonceSize() int { return NonceSize }
func (a *aead) Overhead() int  { return TagSize }

func (a *aead) start(nonce, ad []byte) State {
	var s State // per elemen: lihat catatan di aead2.start
	s.setIV(ivStateRate(a.pfx, algAEAD, Rate, a.rounds, KeySize, NonceSize, TagSize))
	s[2], s[3], s[4], s[5] = a.k[0], a.k[1], a.k[2], a.k[3]
	s[6] = binary.LittleEndian.Uint64(nonce[0:8])
	s[7] = binary.LittleEndian.Uint64(nonce[8:16])
	s.Permute(a.rounds)
	s[4] ^= a.k[0]
	s[5] ^= a.k[1]
	s[6] ^= a.k[2]
	s[7] ^= a.k[3]
	if len(ad) > 0 {
		for len(ad) >= Rate {
			s.xorRate(ad[:Rate])
			s.Permute(a.rounds)
			ad = ad[Rate:]
		}
		var blk [Rate]byte
		copy(blk[:], ad)
		blk[len(ad)] = 0x80
		s.xorRate(blk[:])
		s.Permute(a.rounds)
	}
	s[6] ^= 1 // pemisah domain: AD selesai
	return s
}

func (a *aead) finish(s *State) (tag [TagSize]byte) {
	s[2] ^= a.k[0]
	s[3] ^= a.k[1]
	s[4] ^= a.k[2]
	s[5] ^= a.k[3]
	s.Permute(a.rounds)
	binary.LittleEndian.PutUint64(tag[0:], s[4]^a.k[0])
	binary.LittleEndian.PutUint64(tag[8:], s[5]^a.k[1])
	binary.LittleEndian.PutUint64(tag[16:], s[6]^a.k[2])
	binary.LittleEndian.PutUint64(tag[24:], s[7]^a.k[3])
	return
}

func (a *aead) seal(nonce, ad, pt []byte) []byte {
	s := a.start(nonce, ad)
	out := make([]byte, len(pt)+TagSize)
	full := len(pt) / Rate
	for i := 0; i < full; i++ {
		s.xorRate(pt[i*Rate : (i+1)*Rate])
		s.rateBytes(out[i*Rate:])
		s.Permute(a.rounds)
	}
	last := pt[full*Rate:]
	var blk, rb [Rate]byte
	copy(blk[:], last)
	blk[len(last)] = 0x80
	s.xorRate(blk[:])
	s.rateBytes(rb[:])
	copy(out[full*Rate:], rb[:len(last)])
	tag := a.finish(&s)
	copy(out[len(pt):], tag[:])
	s.wipe()
	return out
}

func (a *aead) open(nonce, ad, ct []byte) ([]byte, bool) {
	c, tag := ct[:len(ct)-TagSize], ct[len(ct)-TagSize:]
	s := a.start(nonce, ad)
	out := make([]byte, len(c))
	full := len(c) / Rate
	for i := 0; i < full; i++ {
		c0 := binary.LittleEndian.Uint64(c[i*Rate:])
		c1 := binary.LittleEndian.Uint64(c[i*Rate+8:])
		binary.LittleEndian.PutUint64(out[i*Rate:], s[0]^c0)
		binary.LittleEndian.PutUint64(out[i*Rate+8:], s[1]^c1)
		s[0], s[1] = c0, c1
		s.Permute(a.rounds)
	}
	last := c[full*Rate:]
	n := len(last)
	var rb [Rate]byte
	s.rateBytes(rb[:])
	for j := 0; j < n; j++ {
		out[full*Rate+j] = rb[j] ^ last[j]
	}
	var nb [Rate]byte
	copy(nb[:], last)
	copy(nb[n:], rb[n:])
	nb[n] ^= 0x80
	s[0] = binary.LittleEndian.Uint64(nb[0:8])
	s[1] = binary.LittleEndian.Uint64(nb[8:16])
	want := a.finish(&s)
	s.wipe()
	if subtle.ConstantTimeCompare(tag, want[:]) != 1 {
		for i := range out {
			out[i] = 0
		}
		return nil, false
	}
	return out, true
}

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("xueue: panjang nonce salah")
	}
	return append(dst, a.seal(nonce, additionalData, plaintext)...)
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("xueue: panjang nonce salah")
	}
	if len(ciphertext) < TagSize {
		return nil, errOpen
	}
	pt, ok := a.open(nonce, additionalData, ciphertext)
	if !ok {
		return nil, errOpen
	}
	return append(dst, pt...), nil
}
