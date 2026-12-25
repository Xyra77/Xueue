package xueue

// Mode kompatibel: membuka file dari keluarga NOL lama (sebelum ganti nama ke Xueue).
// Hanya baca. File baru selalu ditulis dalam format XUE1 (NewStreamWriter).

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// Penanda format file keluarga NOL lama dan Xueue (4 byte pertama file).
const (
	FormatXUE3 = "XUE3" // mode standar (AES-256-GCM, HKDF, Argon2id); format yang disarankan untuk data nyata
	FormatXRC3 = "XRC3" // mode standar untuk kunci publik
	FormatXTH1 = "XTH1" // ambang k-dari-n penerima
	FormatXTL1 = "XTL1" // kunci-waktu (baru terbuka setelah sekian kuadrat berurutan)
	FormatXUE1 = "XUE1" // stream dengan kunci simetris
	FormatXPW1 = "XPW1" // stream dengan password
	FormatXRC1 = "XRC1" // stream untuk penerima kunci publik
	FormatNOL3 = "NOL3"
	FormatNOL2 = "NOL2"
	FormatNOL1 = "NOL1"
)

// DetectFormat mengembalikan penanda format dari awal file (XUE3, XRC3, XTH1, XTL1, XUE1, XUE2, XPW1, XRC1, XRC2,
// NOL3, NOL2, NOL1), atau "". File XUE2 siluman dan XDN1 sengaja tidak bisa dikenali (hasilnya "").
func DetectFormat(head []byte) string {
	if len(head) < 4 {
		return ""
	}
	switch f := string(head[:4]); f {
	case FormatXUE3, FormatXRC3, FormatXTH1, FormatXTL1, FormatXUE1, FormatXUE2, FormatXPW1, FormatXRC1, FormatXRC2, FormatNOL3, FormatNOL2, FormatNOL1:
		return f
	}
	return ""
}

// NewLegacyReader membuka file keluarga NOL lama (NOL3, NOL2, atau NOL1) dan mengembalikan pembaca
// plaintext. opts.AD adalah associated data yang sama seperti saat enkripsi: NOL3 menerima banyak bagian,
// NOL2 dan NOL1 hanya mengenal satu AD mentah (paling banyak satu bagian).
//
// opts.MinLevel tetap berlaku: NOL3 diperiksa dengan levelnya sendiri, sedangkan NOL2 dan NOL1 tidak
// punya pivot sama sekali sehingga dianggap level 0 dan ditolak bila MinLevel >= 1 diminta eksplisit
// (MinLevel 0 atau 1 = default, menerima semua).
//
// NOL3 dan NOL2 dibaca streaming dengan aturan yang sama seperti StreamReader: galat di tengah berarti
// semua keluaran harus dibuang. NOL1 (format pertama) memuat seluruh file ke memori dan baru melepas
// plaintext setelah tag lolos.
func NewLegacyReader(r io.Reader, key []byte, opts *StreamOptions) (io.Reader, error) {
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	ad := o.AD
	if len(key) != KeySize {
		return nil, errors.New("xueue: key harus 32 byte")
	}
	br, ok := r.(*bufio.Reader)
	if !ok || br.Size() < 1<<17 {
		br = bufio.NewReaderSize(r, 1<<17)
	}
	head, _ := br.Peek(4)
	single := func() ([]byte, error) {
		if len(ad) > 1 {
			return nil, errors.New("xueue: format NOL2/NOL1 hanya mengenal satu AD")
		}
		if len(ad) == 1 {
			return ad[0], nil
		}
		return nil, nil
	}
	f := DetectFormat(head)
	if (f == FormatNOL2 || f == FormatNOL1) && o.MinLevel > 1 {
		return nil, ErrLevelTooLow // format tanpa pivot
	}
	switch f {
	case FormatNOL3:
		return newStreamReaderF(famNOL3, br, key, &StreamOptions{AD: ad, MinLevel: o.MinLevel, Workers: o.Workers})
	case FormatNOL2:
		a, err := single()
		if err != nil {
			return nil, err
		}
		return newNOL2Reader(br, key, a)
	case FormatNOL1:
		a, err := single()
		if err != nil {
			return nil, err
		}
		in, err := io.ReadAll(br)
		if err != nil {
			return nil, err
		}
		if len(in) < 4+NonceSize+TagSize {
			return nil, errOpen
		}
		aead := newAEADP(pfxNOL, key, Rounds)
		full := append([]byte(FormatNOL1), a...)
		pt, err := aead.Open(nil, in[4:4+NonceSize], in[4+NonceSize:], full)
		if err != nil {
			return nil, err
		}
		return bytes.NewReader(pt), nil
	case FormatXUE1:
		return nil, errors.New("xueue: ini file XUE1, buka dengan NewStreamReader")
	}
	return nil, errors.New("xueue: bukan file keluarga NOL")
}
