package xueue

// Enkripsi untuk penerima dengan kunci publik: format XRC1. Hibrida X25519 + ML-KEM-768 (keduanya dari
// pustaka standar Go). Aman selama SALAH SATU dari keduanya aman: X25519 melindungi bila ML-KEM ternyata
// lemah, ML-KEM-768 melindungi dari komputer kuantum yang kelak bisa memecah X25519.
//
//	header      = "XRC1" | versi 1 | n penerima (1..64) | 0 | 0 | n x stanza
//	stanza      = X25519 publik efemeral (32) | ciphertext ML-KEM-768 (1088) | kunci file terbungkus (64)
//	kek         = XUE-H-256("XRC1/kek" || ss_mlkem || ss_x25519 || publik efemeral || publik X25519 penerima)
//	terbungkus  = XUE-AE2(kek, nonce nol, AD "XRC1/wrap", kunci file acak 32 byte)
//	sisanya     = stream XUE1 dengan kunci file, AD = [seluruh header XRC1] + AD pengguna
//
// Header ikut diautentikasi lewat AD, jadi stanza tidak bisa ditukar, dihapus, atau ditambah diam-diam.
// Nonce nol aman karena tiap stanza punya kek sendiri (kunci efemeral baru).

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"io"
)

const (
	rcHeaderSize   = 8
	rcStanzaSize   = 32 + mlkem.CiphertextSize768 + 32 + TagSize
	maxRecipients  = 64
	recipPrivSize  = 8 + 32 + mlkem.SeedSize
	recipPubSize   = 8 + 32 + mlkem.EncapsulationKeySize768
	recipPrivMagic = "XKS1"
	recipPubMagic  = "XKP1"
	rcWrapAD       = "XRC1/wrap"
	rcKEKLabel     = "XRC1/kek"
)

var (
	// ErrNotRecipient: tidak ada stanza di file yang bisa dibuka dengan kunci privat ini.
	ErrNotRecipient = errors.New("xueue: file ini tidak ditujukan untuk kunci privat ini")
	errRecipKey     = errors.New("xueue: kunci penerima tidak valid")
)

// RecipientPrivateKey: kunci privat penerima (X25519 + ML-KEM-768).
type RecipientPrivateKey struct {
	x *ecdh.PrivateKey
	m *mlkem.DecapsulationKey768
}

// RecipientPublicKey: kunci publik penerima, dibagikan ke pengirim.
type RecipientPublicKey struct {
	x *ecdh.PublicKey
	m *mlkem.EncapsulationKey768
}

// GenerateRecipientKey membuat kunci penerima baru (sumber acak: crypto/rand).
func GenerateRecipientKey() (*RecipientPrivateKey, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	m, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &RecipientPrivateKey{x: x, m: m}, nil
}

// Public mengembalikan kunci publik.
func (k *RecipientPrivateKey) Public() *RecipientPublicKey {
	return &RecipientPublicKey{x: k.x.PublicKey(), m: k.m.EncapsulationKey()}
}

// Bytes: "XKS1" | versi 1 | 0 0 0 | X25519 privat (32) | seed ML-KEM (64). RAHASIA: simpan dengan izin 0600.
func (k *RecipientPrivateKey) Bytes() []byte {
	b := append([]byte(recipPrivMagic), 1, 0, 0, 0)
	b = append(b, k.x.Bytes()...)
	return append(b, k.m.Bytes()...)
}

// ParseRecipientPrivateKey membaca hasil RecipientPrivateKey.Bytes.
func ParseRecipientPrivateKey(b []byte) (*RecipientPrivateKey, error) {
	if len(b) != recipPrivSize || string(b[:4]) != recipPrivMagic || b[4] != 1 || b[5]|b[6]|b[7] != 0 {
		return nil, errRecipKey
	}
	x, err := ecdh.X25519().NewPrivateKey(b[8:40])
	if err != nil {
		return nil, errRecipKey
	}
	m, err := mlkem.NewDecapsulationKey768(b[40:])
	if err != nil {
		return nil, errRecipKey
	}
	return &RecipientPrivateKey{x: x, m: m}, nil
}

// Bytes: "XKP1" | versi 1 | 0 0 0 | X25519 publik (32) | kunci enkapsulasi ML-KEM-768 (1184).
func (p *RecipientPublicKey) Bytes() []byte {
	b := append([]byte(recipPubMagic), 1, 0, 0, 0)
	b = append(b, p.x.Bytes()...)
	return append(b, p.m.Bytes()...)
}

// ParseRecipientPublicKey membaca hasil RecipientPublicKey.Bytes.
func ParseRecipientPublicKey(b []byte) (*RecipientPublicKey, error) {
	if len(b) != recipPubSize || string(b[:4]) != recipPubMagic || b[4] != 1 || b[5]|b[6]|b[7] != 0 {
		return nil, errRecipKey
	}
	x, err := ecdh.X25519().NewPublicKey(b[8:40])
	if err != nil {
		return nil, errRecipKey
	}
	m, err := mlkem.NewEncapsulationKey768(b[40:])
	if err != nil {
		return nil, errRecipKey
	}
	return &RecipientPublicKey{x: x, m: m}, nil
}

func rcKEK(ssM, ssX, ephPub, recipX []byte) (out []byte) {
	secretDo(func() { prepareStack(); out = rcKEKInner(ssM, ssX, ephPub, recipX) })
	return
}

func rcKEKInner(ssM, ssX, ephPub, recipX []byte) []byte {
	defer burnStack()
	d := newDigest(32, Rounds)
	d.Write([]byte(rcKEKLabel))
	d.Write(ssM)
	d.Write(ssX)
	d.Write(ephPub)
	d.Write(recipX)
	return d.Sum(nil)
}

// NewRecipientWriter mengenkripsi untuk satu atau lebih penerima (maksimal 64). Close WAJIB dipanggil.
func NewRecipientWriter(w io.Writer, to []*RecipientPublicKey, opts *StreamOptions) (*StreamWriter, error) {
	if len(to) < 1 || len(to) > maxRecipients {
		return nil, errors.New("xueue: jumlah penerima harus 1..64")
	}
	fileKey := make([]byte, KeySize)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	defer wipeBytes(fileKey)
	hdr := make([]byte, rcHeaderSize, rcHeaderSize+len(to)*rcStanzaSize)
	copy(hdr, FormatXRC1)
	hdr[4], hdr[5] = 1, byte(len(to))
	var nonce [NonceSize]byte
	for _, p := range to {
		if p == nil {
			return nil, errRecipKey
		}
		e, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ssX, err := e.ECDH(p.x)
		if err != nil {
			return nil, err
		}
		ssM, ctM := p.m.Encapsulate()
		ep := e.PublicKey().Bytes()
		kek := rcKEK(ssM, ssX, ep, p.x.Bytes())
		hdr = append(hdr, ep...)
		hdr = append(hdr, ctM...)
		hdr = newAEAD2(kek, Rounds).Seal(hdr, nonce[:], fileKey, []byte(rcWrapAD))
		wipeBytes(kek)
		wipeBytes(ssX)
		wipeBytes(ssM)
	}
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	o.AD = append([][]byte{hdr}, o.AD...)
	return NewStreamWriter(w, fileKey, &o)
}

// NewRecipientReader membuka file XRC1 dengan kunci privat penerima.
func NewRecipientReader(r io.Reader, key *RecipientPrivateKey, opts *StreamOptions) (*StreamReader, error) {
	if key == nil {
		return nil, errRecipKey
	}
	hdr := make([]byte, rcHeaderSize)
	if _, err := io.ReadFull(r, hdr); err != nil || string(hdr[:4]) != FormatXRC1 || hdr[4] != 1 || hdr[6]|hdr[7] != 0 {
		return nil, errors.New("xueue: bukan file XRC1")
	}
	n := int(hdr[5])
	if n < 1 || n > maxRecipients {
		return nil, errors.New("xueue: jumlah penerima di header tidak valid")
	}
	hdr = append(hdr, make([]byte, n*rcStanzaSize)...)
	if _, err := io.ReadFull(r, hdr[rcHeaderSize:]); err != nil {
		return nil, errors.New("xueue: header XRC1 terpotong")
	}
	myX := key.x.PublicKey().Bytes()
	var nonce [NonceSize]byte
	var fileKey []byte
	for i := 0; i < n; i++ {
		st := hdr[rcHeaderSize+i*rcStanzaSize:][:rcStanzaSize]
		ep, ctM, wrapped := st[:32], st[32:32+mlkem.CiphertextSize768], st[32+mlkem.CiphertextSize768:]
		ssM, err := key.m.Decapsulate(ctM)
		if err != nil {
			continue
		}
		epk, err := ecdh.X25519().NewPublicKey(ep)
		if err != nil {
			continue
		}
		ssX, err := key.x.ECDH(epk)
		if err != nil {
			continue
		}
		kek := rcKEK(ssM, ssX, ep, myX)
		fk, err := newAEAD2(kek, Rounds).Open(nil, nonce[:], wrapped, []byte(rcWrapAD))
		wipeBytes(kek)
		if err == nil && fileKey == nil {
			fileKey = fk
		}
	}
	if fileKey == nil {
		return nil, ErrNotRecipient
	}
	defer wipeBytes(fileKey)
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	o.AD = append([][]byte{hdr}, o.AD...)
	return NewStreamReader(r, fileKey, &o)
}
