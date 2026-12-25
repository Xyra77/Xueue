package xueue

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// XUE-AE2: AEAD duplex seperti XUE-AE, tapi rate 32 byte (lane 0 dan 1) dan capacity 256 bit
// (lane 2 dan 3). Tiap permutasi memproses 32 byte, dua kali XUE-AE. Key 256, nonce 128, tag 256.
//
//	state awal [IV | nonce | K[0:16] | K[16:32]] -> P -> lane2,3 ^= K -> serap AD (blok 32 byte, pad 10*)
//	-> lane3 ^= 1 -> enkripsi per 32 byte (P di antara blok) -> lane2,3 ^= K -> P -> tag = lane2,3 ^ K
//
// Batas generik keyed duplex dengan capacity 256 bit tetap jauh di atas 128 bit untuk jumlah data
// yang realistis. Tetap EKSPERIMENTAL seperti seluruh Xueue.

const (
	algAEAD2 = 0x42 // 'B'
	// Rate2: byte per permutasi pada XUE-AE2.
	Rate2 = 32
)

type aead2 struct {
	k      [4]uint64
	rounds int
	pfx    prefix
}

// NewAEAD2 membuat XUE-AE2 dari key 32 byte. Nonce 16 byte TIDAK BOLEH dipakai ulang dengan key yang sama.
func NewAEAD2(key []byte) (cipher.AEAD, error) { return NewAEAD2Rounds(key, Rounds) }

// NewAEAD2Rounds sama seperti NewAEAD2 dengan jumlah ronde yang bisa diatur (dipakai level stream XUE1).
func NewAEAD2Rounds(key []byte, rounds int) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("xueue: key harus 32 byte")
	}
	if err := checkRounds(rounds); err != nil {
		return nil, err
	}
	return newAEAD2(key, rounds), nil
}

func newAEAD2(key []byte, rounds int) *aead2 { return newAEAD2P(pfxXUE, key, rounds) }

func newAEAD2P(p prefix, key []byte, rounds int) *aead2 {
	a := &aead2{rounds: rounds, pfx: p}
	for i := range a.k {
		a.k[i] = binary.LittleEndian.Uint64(key[8*i:])
	}
	return a
}

func (a *aead2) NonceSize() int { return NonceSize }
func (a *aead2) Overhead() int  { return TagSize }

func (a *aead2) start(nonce, ad []byte) State {
	// Diisi per elemen, bukan dengan literal komposit: literal komposit dibentuk compiler di slot stack
	// sementara lalu disalin, dan slot itu meninggalkan kunci mentah di frame yang sudah mati (terukur lewat
	// TestMemScan: kunci diikuti IV "XUE\x01B..." di stack goroutine).
	var s State
	s.setIV(ivStateRate(a.pfx, algAEAD2, Rate2, a.rounds, KeySize, NonceSize, TagSize))
	s[2] = binary.LittleEndian.Uint64(nonce[0:])
	s[3] = binary.LittleEndian.Uint64(nonce[8:])
	s[4], s[5], s[6], s[7] = a.k[0], a.k[1], a.k[2], a.k[3]
	s.Permute(a.rounds)
	s[4] ^= a.k[0]
	s[5] ^= a.k[1]
	s[6] ^= a.k[2]
	s[7] ^= a.k[3]
	if len(ad) > 0 {
		for len(ad) >= Rate2 {
			s[0] ^= binary.LittleEndian.Uint64(ad[0:])
			s[1] ^= binary.LittleEndian.Uint64(ad[8:])
			s[2] ^= binary.LittleEndian.Uint64(ad[16:])
			s[3] ^= binary.LittleEndian.Uint64(ad[24:])
			s.Permute(a.rounds)
			ad = ad[Rate2:]
		}
		var blk [Rate2]byte
		copy(blk[:], ad)
		blk[len(ad)] = 0x80
		s[0] ^= binary.LittleEndian.Uint64(blk[0:])
		s[1] ^= binary.LittleEndian.Uint64(blk[8:])
		s[2] ^= binary.LittleEndian.Uint64(blk[16:])
		s[3] ^= binary.LittleEndian.Uint64(blk[24:])
		s.Permute(a.rounds)
	}
	s[6] ^= 1 // pemisah domain: AD selesai
	return s
}

func (a *aead2) finish(s *State, tag []byte) {
	s[4] ^= a.k[0]
	s[5] ^= a.k[1]
	s[6] ^= a.k[2]
	s[7] ^= a.k[3]
	s.Permute(a.rounds)
	binary.LittleEndian.PutUint64(tag[0:], s[4]^a.k[0])
	binary.LittleEndian.PutUint64(tag[8:], s[5]^a.k[1])
	binary.LittleEndian.PutUint64(tag[16:], s[6]^a.k[2])
	binary.LittleEndian.PutUint64(tag[24:], s[7]^a.k[3])
}

func rate2Bytes(s *State, b *[Rate2]byte) {
	binary.LittleEndian.PutUint64(b[0:], s[0])
	binary.LittleEndian.PutUint64(b[8:], s[1])
	binary.LittleEndian.PutUint64(b[16:], s[2])
	binary.LittleEndian.PutUint64(b[24:], s[3])
}

func setRate2(s *State, b *[Rate2]byte) {
	s[0] = binary.LittleEndian.Uint64(b[0:])
	s[1] = binary.LittleEndian.Uint64(b[8:])
	s[2] = binary.LittleEndian.Uint64(b[16:])
	s[3] = binary.LittleEndian.Uint64(b[24:])
}

// sliceForAppend memperpanjang in sebanyak n byte; head = hasil lengkap, tail = n byte baru.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

// sealInto mengenkripsi pt ke out (len(out) = len(pt)+TagSize). out boleh sama persis dengan pt
// (tumpang tindih tepat), karena tiap blok dibaca dulu baru ditulis.
func (a *aead2) sealInto(out, nonce, pt, ad []byte) {
	s := a.start(nonce, ad)
	full := len(pt) / Rate2
	for i := 0; i < full; i++ {
		p, o := pt[i*Rate2:], out[i*Rate2:]
		s[0] ^= binary.LittleEndian.Uint64(p[0:])
		s[1] ^= binary.LittleEndian.Uint64(p[8:])
		s[2] ^= binary.LittleEndian.Uint64(p[16:])
		s[3] ^= binary.LittleEndian.Uint64(p[24:])
		binary.LittleEndian.PutUint64(o[0:], s[0])
		binary.LittleEndian.PutUint64(o[8:], s[1])
		binary.LittleEndian.PutUint64(o[16:], s[2])
		binary.LittleEndian.PutUint64(o[24:], s[3])
		s.Permute(a.rounds)
	}
	last := pt[full*Rate2:]
	n := len(last)
	var rb [Rate2]byte
	rate2Bytes(&s, &rb)
	for j := 0; j < n; j++ {
		rb[j] ^= last[j]
	}
	copy(out[full*Rate2:], rb[:n])
	rb[n] ^= 0x80
	setRate2(&s, &rb)
	a.finish(&s, out[len(pt):len(pt)+TagSize])
	s.wipe()
}

// openInto mendekripsi c (tanpa tag) ke out dan memeriksa tag. Gagal => out dinolkan.
func (a *aead2) openInto(out, nonce, c, tag, ad []byte) bool {
	s := a.start(nonce, ad)
	full := len(c) / Rate2
	for i := 0; i < full; i++ {
		cb, o := c[i*Rate2:], out[i*Rate2:]
		c0 := binary.LittleEndian.Uint64(cb[0:])
		c1 := binary.LittleEndian.Uint64(cb[8:])
		c2 := binary.LittleEndian.Uint64(cb[16:])
		c3 := binary.LittleEndian.Uint64(cb[24:])
		binary.LittleEndian.PutUint64(o[0:], s[0]^c0)
		binary.LittleEndian.PutUint64(o[8:], s[1]^c1)
		binary.LittleEndian.PutUint64(o[16:], s[2]^c2)
		binary.LittleEndian.PutUint64(o[24:], s[3]^c3)
		s[0], s[1], s[2], s[3] = c0, c1, c2, c3
		s.Permute(a.rounds)
	}
	last := c[full*Rate2:]
	n := len(last)
	var rb [Rate2]byte
	rate2Bytes(&s, &rb)
	for j := 0; j < n; j++ {
		x := last[j]
		out[full*Rate2+j] = rb[j] ^ x
		rb[j] = x
	}
	rb[n] ^= 0x80
	setRate2(&s, &rb)
	var want [TagSize]byte
	a.finish(&s, want[:])
	s.wipe()
	if subtle.ConstantTimeCompare(tag, want[:]) != 1 {
		for i := range out[:len(c)] {
			out[i] = 0
		}
		return false
	}
	return true
}

func (a *aead2) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("xueue: panjang nonce salah")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+TagSize)
	a.sealInto(out, nonce, plaintext, additionalData)
	return ret
}

func (a *aead2) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("xueue: panjang nonce salah")
	}
	if len(ciphertext) < TagSize {
		return nil, errOpen
	}
	c, tag := ciphertext[:len(ciphertext)-TagSize], ciphertext[len(ciphertext)-TagSize:]
	var t [TagSize]byte
	copy(t[:], tag) // tag disalin dulu: bila dst menimpa ciphertext, tag tidak ikut tertimpa
	ret, out := sliceForAppend(dst, len(c))
	if !a.openInto(out, nonce, c, t[:], additionalData) {
		return nil, errOpen
	}
	return ret, nil
}
