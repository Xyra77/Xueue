package xueue

// XCH1: jadwal kunci handshake dan record. Bagian ini murni (tanpa jaringan dan tanpa acak) supaya bisa diuji
// bit demi bit terhadap tools/xueue_channel.py. Protokol lengkap: channel.go, spesifikasi: SPEC.md bagian 15.

import (
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

const (
	chMagic       = "XCH1"
	chHdrLen      = 8
	chMaxBody     = 16384
	chRecOverhead = 3 + TagSize + 16 // tipe + panjang isi + tag XUE-AE2 + tag GCM
	chMaxRecord   = 2 + 18432        // header + Padme(16387) + overhead masih di bawah ini
	chTFull1      = 1
	chTFull2      = 2
	chTRes1       = 3
	chTRes2       = 4
	chTFin        = 5
	recData       = 1
	recAck        = 2
	recFin        = 3
	recPing       = 4
	recBye        = 5
	chFlagAuth    = 1
)

var errChRecord = errors.New("xueue: record XCH1 rusak atau dimanipulasi")

func chHeader(typ, level, flags byte) []byte {
	return []byte{'X', 'C', 'H', '1', 1, typ, level, flags}
}

// hsState: dua rantai kunci terpisah (ckX lewat XUE-MAC, ckS lewat HKDF-SHA-512) dan transkrip T.
type hsState struct {
	ckX, ckS []byte
	t        []byte
}

func newHS(prologue []byte) *hsState {
	s := sha512.Sum512([]byte("XCH1/ck"))
	h := &hsState{ckS: append([]byte(nil), s[:]...), ckX: sum32([]byte("XCH1/ck"))}
	h.t = append(h.t, prologue...)
	return h
}

func (h *hsState) absorb(b []byte) { h.t = append(h.t, b...) }

func (h *hsState) mixPair(forX, forS []byte) {
	nx := xmac(h.ckX, "XCH1/mix", forX)
	ns := hkdfExtract(h.ckS, forS)
	wipeBytes(h.ckX)
	wipeBytes(h.ckS)
	h.ckX, h.ckS = nx, ns
}

func (h *hsState) mix(x []byte) { h.mixPair(x, x) }

func (h *hsState) derive(label string) (kx, ks, thS, thX []byte) {
	s := sha512.Sum512(h.t)
	thS = s[:]
	thX = sum32(h.t)
	lab := "XCH1/" + label
	kx = xmac(h.ckX, lab, thX)
	ks = hkdfExpand(h.ckS, append([]byte(lab), thS...), 32)
	return
}

func (h *hsState) seal(label string, pt []byte) []byte {
	var c []byte
	secretDo(func() {
		kx, ks, thS, thX := h.derive(label)
		inner := newAEAD2(kx, Rounds).Seal(nil, make([]byte, 16), pt, thX)
		c = newGCM(ks).Seal(nil, make([]byte, 12), inner, thS)
		wipeBytes(kx)
		wipeBytes(ks)
	})
	h.absorb(c)
	return c
}

func (h *hsState) open(label string, c []byte) ([]byte, error) {
	var pt []byte
	var err error
	secretDo(func() {
		kx, ks, thS, thX := h.derive(label)
		defer wipeBytes(kx)
		defer wipeBytes(ks)
		inner, e := newGCM(ks).Open(nil, make([]byte, 12), c, thS)
		if e != nil {
			err = errChHandshake
			return
		}
		pt, e = newAEAD2(kx, Rounds).Open(nil, make([]byte, 16), inner, thX)
		if e != nil {
			err = errChHandshake
		}
	})
	if err != nil {
		return nil, err
	}
	h.absorb(c)
	return pt, nil
}

type keyPair struct{ x, s []byte }

func (k keyPair) wipe() { wipeBytes(k.x); wipeBytes(k.s) }

// finish: kunci dua arah, rahasia resume berikutnya, dan pesan konfirmasi klien (m3). T tidak berubah.
func (h *hsState) finish() (c2s, s2c, rs keyPair, m3 []byte) {
	secretDo(func() {
		x, s, _, _ := h.derive("c2s")
		c2s = keyPair{x, s}
		x, s, _, _ = h.derive("s2c")
		s2c = keyPair{x, s}
		x, s, _, _ = h.derive("res")
		rs = keyPair{x, s}
		kx, ks, thS, thX := h.derive("m3")
		inner := newAEAD2(kx, Rounds).Seal(nil, make([]byte, 16), nil, thX)
		m3 = append(chHeader(chTFin, 0, 0), newGCM(ks).Seal(nil, make([]byte, 12), inner, thS)...)
		wipeBytes(kx)
		wipeBytes(ks)
	})
	return
}

func (h *hsState) wipe() {
	wipeBytes(h.ckX)
	wipeBytes(h.ckS)
	h.t = nil
}

// chanDir: satu arah record dengan dua rantai kunci di arena terkunci dan pivot setiap `interval` record.
type chanDir struct {
	kx, ks   *lockedKey
	interval uint64
	rounds   int
	seq      uint64
	encX     *aead2
	encS     cipher.AEAD
	pad      bool
}

func newChanDir(k keyPair, level int, pad bool) *chanDir {
	lp, _ := SecureLevelParams(level)
	return &chanDir{kx: newLockedKey(k.x), ks: newLockedKey(k.s), interval: uint64(lp.PivotEvery), rounds: lp.Rounds, pad: pad}
}

// step menyiapkan kunci untuk record berikutnya dan mengembalikan nonce-nya.
func (d *chanDir) step() (n16 [16]byte, n12 [12]byte) {
	secretDo(func() {
		prepareStack()
		if d.seq%d.interval == 0 {
			if d.seq > 0 {
				d.kx.replace(xmac(d.kx.b, "XCH1/pivot", nil))
				d.ks.replace(hkdfExpand(d.ks.b, []byte("XCH1/pivot"), 32))
				if d.encX != nil {
					d.encX.k = [4]uint64{}
				}
			}
			ex := xmac(d.kx.b, "XCH1/enc", nil)
			es := hkdfExpand(d.ks.b, []byte("XCH1/enc"), 32)
			d.encX = newAEAD2(ex, d.rounds)
			d.encS = newGCM(es)
			wipeBytes(ex)
			wipeBytes(es)
		}
		burnStack()
	})
	binary.BigEndian.PutUint64(n16[:], d.seq)
	binary.BigEndian.PutUint64(n12[:], d.seq)
	d.seq++
	return
}

// seal menambahkan satu record (header 2 byte + ciphertext) ke dst.
func (d *chanDir) seal(dst []byte, typ byte, body []byte) []byte {
	if len(body) > chMaxBody {
		panic("xueue: isi record terlalu besar")
	}
	n := 3 + len(body)
	if d.pad {
		m := n
		if m < 64 {
			m = 64
		}
		n = int(Padme(uint64(m)))
	}
	inner := make([]byte, n)
	inner[0] = typ
	binary.BigEndian.PutUint16(inner[1:3], uint16(len(body)))
	copy(inner[3:], body)
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(n+TagSize+16))
	n16, n12 := d.step()
	x := d.encX.Seal(inner[:0], n16[:], inner, h[:])
	dst = append(dst, h[:]...)
	return d.encS.Seal(dst, n12[:], x, h[:])
}

// open membuka satu record (tanpa header 2 byte; hdr = header itu). Mengembalikan tipe dan isi.
func (d *chanDir) open(hdr, c []byte) (byte, []byte, error) {
	n16, n12 := d.step()
	x, err := d.encS.Open(c[:0], n12[:], c, hdr)
	if err != nil {
		return 0, nil, errChRecord
	}
	inner, err := d.encX.Open(x[:0], n16[:], x, hdr)
	if err != nil || len(inner) < 3 {
		return 0, nil, errChRecord
	}
	bl := int(binary.BigEndian.Uint16(inner[1:3]))
	if 3+bl > len(inner) {
		return 0, nil, errChRecord
	}
	var nz byte
	for _, b := range inner[3+bl:] {
		nz |= b
	}
	if nz != 0 {
		return 0, nil, errChRecord
	}
	return inner[0], inner[3 : 3+bl], nil
}

func (d *chanDir) wipe() {
	d.kx.free()
	d.ks.free()
	if d.encX != nil {
		d.encX.k = [4]uint64{}
	}
	d.encS = nil
}

func sum32(b []byte) []byte {
	out, _ := Sum(b, 32)
	return out
}
