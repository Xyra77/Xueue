package xueue

// XRC2: kunci publik versi keamanan tinggi. Sama dengan XRC1 (X25519 + ML-KEM-768), tetapi:
//   - dua kek terpisah: kekX = XUE-H-256("XRC2/kek" || ss_mlkem || ss_x25519 || ep || rx),
//     kekS = HKDF-SHA-512(ikm = ss_mlkem || ss_x25519, salt = ep || rx, info "XRC2/kek")
//   - kunci file dibungkus dua lapis: AES-256-GCM(kekS, XUE-AE2(kekX, kunci file))   (80 byte)
//   - badan file adalah XUE2 (kaskade) dengan master = kunci file, AD = [header XRC2] + AD pengguna.
// Mode siluman tidak tersedia: kunci publik X25519 dan ciphertext ML-KEM punya struktur yang bisa dikenali
// (penyamarannya, Elligator, tidak ada di pustaka standar Go).

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"io"
)

const (
	rc2WrapSize   = KeySize + TagSize + 16
	rc2StanzaSize = 32 + mlkem.CiphertextSize768 + rc2WrapSize
	rc2WrapAD     = "XRC2/wrap"
)

func rc2Keks(ssM, ssX, ep, rx []byte) (kx, ks []byte) {
	secretDo(func() { prepareStack(); kx, ks = rc2KeksInner(ssM, ssX, ep, rx) })
	return
}

func rc2KeksInner(ssM, ssX, ep, rx []byte) (kx, ks []byte) {
	defer burnStack()
	d := newDigest(32, Rounds)
	d.Write([]byte("XRC2/kek"))
	d.Write(ssM)
	d.Write(ssX)
	d.Write(ep)
	d.Write(rx)
	kx = d.Sum(nil)
	ks, _ = hkdf.Key(sha512.New, cat(ssM, ssX), cat(ep, rx), "XRC2/kek", 32)
	return
}

func rc2Wrap(kx, ks, fileKey []byte) []byte {
	var n16 [16]byte
	var n12 [12]byte
	inner := newAEAD2(kx, Rounds).Seal(nil, n16[:], fileKey, []byte(rc2WrapAD))
	return newGCM(ks).Seal(nil, n12[:], inner, []byte(rc2WrapAD))
}

func rc2Unwrap(kx, ks, wrapped []byte) ([]byte, error) {
	var n16 [16]byte
	var n12 [12]byte
	inner, err := newGCM(ks).Open(nil, n12[:], wrapped, []byte(rc2WrapAD))
	if err != nil {
		return nil, err
	}
	return newAEAD2(kx, Rounds).Open(nil, n16[:], inner, []byte(rc2WrapAD))
}

// NewSecureRecipientWriter mengenkripsi XRC2 untuk 1..64 penerima. opts.Stealth tidak didukung.
func NewSecureRecipientWriter(w io.Writer, to []*RecipientPublicKey, opts *SecureOptions) (*SecureWriter, error) {
	if opts != nil && opts.Stealth {
		return nil, errors.New("xueue: mode siluman tidak tersedia untuk kunci publik")
	}
	if len(to) < 1 || len(to) > maxRecipients {
		return nil, errors.New("xueue: jumlah penerima harus 1..64")
	}
	fileKey := make([]byte, KeySize)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	defer wipeBytes(fileKey)
	hdr := make([]byte, rcHeaderSize, rcHeaderSize+len(to)*rc2StanzaSize)
	copy(hdr, FormatXRC2)
	hdr[4], hdr[5] = 1, byte(len(to))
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
		kx, ks := rc2Keks(ssM, ssX, ep, p.x.Bytes())
		hdr = append(hdr, ep...)
		hdr = append(hdr, ctM...)
		hdr = append(hdr, rc2Wrap(kx, ks, fileKey)...)
		wipeBytes(kx)
		wipeBytes(ks)
		wipeBytes(ssX)
		wipeBytes(ssM)
	}
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	salt, err := secureSalt(opts)
	if err != nil {
		return nil, err
	}
	return newSecureWriter(w, fileKey, salt, PasswordParams{}, opts, hdr)
}

// NewSecureRecipientReader membuka XRC2 dengan kunci privat penerima.
func NewSecureRecipientReader(r io.Reader, key *RecipientPrivateKey, opts *SecureOptions) (*SecureReader, error) {
	if key == nil {
		return nil, errRecipKey
	}
	br := bufioOf(r)
	hdr := make([]byte, rcHeaderSize)
	if _, err := io.ReadFull(br, hdr); err != nil || string(hdr[:4]) != FormatXRC2 || hdr[4] != 1 || hdr[6]|hdr[7] != 0 {
		return nil, errors.New("xueue: bukan file XRC2")
	}
	n := int(hdr[5])
	if n < 1 || n > maxRecipients {
		return nil, errors.New("xueue: jumlah penerima di header tidak valid")
	}
	hdr = append(hdr, make([]byte, n*rc2StanzaSize)...)
	if _, err := io.ReadFull(br, hdr[rcHeaderSize:]); err != nil {
		return nil, errors.New("xueue: header XRC2 terpotong")
	}
	myX := key.x.PublicKey().Bytes()
	var fileKey []byte
	for i := 0; i < n; i++ {
		st := hdr[rcHeaderSize+i*rc2StanzaSize:][:rc2StanzaSize]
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
		kx, ks := rc2Keks(ssM, ssX, ep, myX)
		fk, err := rc2Unwrap(kx, ks, wrapped)
		wipeBytes(kx)
		wipeBytes(ks)
		if err == nil && fileKey == nil {
			fileKey = fk
		}
	}
	if fileKey == nil {
		return nil, ErrNotRecipient
	}
	defer wipeBytes(fileKey)
	var o SecureOptions
	if opts != nil {
		o = *opts
	}
	o.Stealth = false
	prefix, err := readSecurePrefix(br)
	if err != nil {
		return nil, err
	}
	return openSecure(br, prefix, false, func(_, _ []byte) ([]byte, error) { return append([]byte(nil), fileKey...), nil }, false, &o, hdr)
}
