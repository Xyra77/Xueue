package xueue

// Enkripsi dengan password: format XPW1.
//
//	header (32) = "XPW1" | versi 1 | log2 jumlah blok | putaran | 0 | salt acak (24)
//	kunci       = XUE-PWKDF(password, salt, log2 blok, putaran)
//	sisanya     = stream XUE1 dengan kunci itu, AD = [header XPW1] + AD pengguna
//
// XUE-PWKDF (gaya Argon2i, memory-hard): memori 2^log2 blok x 64 byte diisi berurutan; tiap blok
// G(blok sebelumnya, blok referensi) dengan G(X,Y) = P(X^Y) ^ X ^ Y (P = XUE-P 24 ronde). Indeks
// referensi diturunkan dari salt dan nomor putaran saja (tidak bergantung password), jadi pola akses
// memori tidak membocorkan password lewat cache-timing. Lihat tools/xueue_stream.py (pwkdf).
// EKSPERIMENTAL: belum dianalisis pihak lain; kekuatannya bergantung pada memori yang dipakai.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

// PasswordParams: biaya KDF password. Memori = 64 << MemLog2 byte.
type PasswordParams struct {
	MemLog2 int // log2 jumlah blok 64 byte, 8..30 (19 = 32 MiB)
	Passes  int // putaran, 1..16
}

// DefaultPasswordParams: 32 MiB, 3 putaran (sekitar 1 detik di satu core 2 GHz).
var DefaultPasswordParams = PasswordParams{MemLog2: 19, Passes: 3}

const (
	pwHeaderSize = 32
	// DefaultMaxPasswordMemLog2: pembaca menolak file yang meminta memori KDF lebih dari 2^24 blok (1 GiB),
	// supaya file jahat tidak bisa menghabiskan memori. Bisa dinaikkan lewat NewPasswordReader.
	DefaultMaxPasswordMemLog2 = 24
)

var (
	// ErrWrongPassword: password salah (atau header diubah).
	ErrWrongPassword = errors.New("xueue: password salah atau file diubah")
	// ErrPasswordCost: parameter KDF di file melebihi batas memori yang diizinkan pembaca.
	ErrPasswordCost = errors.New("xueue: file meminta memori KDF melebihi batas (naikkan batas bila file ini memang dipercaya)")
	errPWParams     = errors.New("xueue: parameter password tidak valid (MemLog2 8..30, Passes 1..16)")
)

func (p PasswordParams) valid() bool {
	return p.MemLog2 >= 8 && p.MemLog2 <= 30 && p.Passes >= 1 && p.Passes <= 16
}

func u32le(x int) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(x))
	return b[:]
}

func stateFromBytes(b []byte) (s State) {
	for i := range s {
		s[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return
}

// DeriveKeyFromPassword menurunkan kunci 32 byte dari password dan salt dengan XUE-PWKDF.
func DeriveKeyFromPassword(password, salt []byte, p PasswordParams) ([]byte, error) {
	if !p.valid() {
		return nil, errPWParams
	}
	return pwkdf(password, salt, p.MemLog2, p.Passes), nil
}

func pwkdf(password, salt []byte, mlog, passes int) (out []byte) {
	secretDo(func() { prepareStack(); out = pwkdfInner(password, salt, mlog, passes) })
	return
}

func pwkdfInner(password, salt []byte, mlog, passes int) []byte {
	defer burnStack()
	m := 1 << mlog
	x := NewXOF()
	x.Write([]byte("XUE-PWKDF"))
	x.Write(u32le(mlog))
	x.Write(u32le(passes))
	x.Write(u32le(len(salt)))
	x.Write(salt)
	x.Write(u32le(len(password)))
	x.Write(password)
	var h [128]byte
	x.Read(h[:])
	B := make([]State, m)
	B[0], B[1] = stateFromBytes(h[:64]), stateFromBytes(h[64:])
	for i := range h {
		h[i] = 0
	}
	var ib [4096]byte
	for p := 0; p < passes; p++ {
		ix := NewXOF()
		ix.Write([]byte("XUE-PWKDF/idx"))
		ix.Write(salt)
		ix.Write(u32le(p))
		pos := len(ib) // indeks ke-j ada di byte 4j aliran XOF
		next := func() uint32 {
			if pos == len(ib) {
				ix.Read(ib[:])
				pos = 0
			}
			v := binary.LittleEndian.Uint32(ib[pos:])
			pos += 4
			return v
		}
		start := 0
		if p == 0 {
			next()
			next()
			start = 2
		}
		for j := start; j < m; j++ {
			rj := next()
			var ref int
			if p == 0 {
				ref = int(rj % uint32(j))
			} else {
				ref = int(rj % uint32(m))
			}
			prev := &B[(j-1+m)&(m-1)]
			y := &B[ref]
			var r State
			for i := range r {
				r[i] = prev[i] ^ y[i]
			}
			q := r
			q.Permute(Rounds)
			if p == 0 {
				for i := range q {
					q[i] ^= r[i]
				}
			} else {
				for i := range q {
					q[i] ^= r[i] ^ B[j][i]
				}
			}
			B[j] = q
		}
	}
	var last [64]byte
	for i, w := range B[m-1] {
		binary.LittleEndian.PutUint64(last[8*i:], w)
	}
	for i := range B {
		B[i] = State{}
	}
	o := NewXOF()
	o.Write([]byte("XUE-PWKDF/out"))
	o.Write(last[:])
	out := make([]byte, 32)
	o.Read(out)
	return out
}

// NewPasswordWriter mengenkripsi ke format XPW1 dengan password. Close WAJIB dipanggil.
// p nol = DefaultPasswordParams. Salt dari opts.Rand (default crypto/rand).
func NewPasswordWriter(w io.Writer, password []byte, p PasswordParams, opts *StreamOptions) (*StreamWriter, error) {
	if p == (PasswordParams{}) {
		p = DefaultPasswordParams
	}
	if !p.valid() {
		return nil, errPWParams
	}
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	rnd := o.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	hdr := make([]byte, pwHeaderSize)
	copy(hdr, FormatXPW1)
	hdr[4], hdr[5], hdr[6] = 1, byte(p.MemLog2), byte(p.Passes)
	if _, err := io.ReadFull(rnd, hdr[8:]); err != nil {
		return nil, err
	}
	key := pwkdf(password, hdr[8:], p.MemLog2, p.Passes)
	defer wipeBytes(key)
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	o.AD = append([][]byte{hdr}, o.AD...)
	return NewStreamWriter(w, key, &o)
}

// NewPasswordReader membuka file XPW1. maxMemLog2 <= 0 berarti DefaultMaxPasswordMemLog2.
func NewPasswordReader(r io.Reader, password []byte, maxMemLog2 int, opts *StreamOptions) (*StreamReader, error) {
	if maxMemLog2 <= 0 {
		maxMemLog2 = DefaultMaxPasswordMemLog2
	}
	hdr := make([]byte, pwHeaderSize)
	if _, err := io.ReadFull(r, hdr); err != nil || string(hdr[:4]) != FormatXPW1 || hdr[4] != 1 || hdr[7] != 0 {
		return nil, errors.New("xueue: bukan file XPW1")
	}
	p := PasswordParams{MemLog2: int(hdr[5]), Passes: int(hdr[6])}
	if !p.valid() {
		return nil, errPWParams
	}
	if p.costTooHigh(maxMemLog2) {
		return nil, ErrPasswordCost
	}
	key := pwkdf(password, hdr[8:], p.MemLog2, p.Passes)
	defer wipeBytes(key)
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	o.AD = append([][]byte{hdr}, o.AD...)
	sr, err := NewStreamReader(r, key, &o)
	if errors.Is(err, ErrWrongKey) {
		return nil, ErrWrongPassword
	}
	return sr, err
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// costTooHigh: memori melebihi batas, ATAU kerja total (memori x putaran) lebih dari 2x batas memori. Dulu hanya
// memori yang dibatasi, sehingga 16 putaran pada memori maksimum (sekitar 3,5 menit untuk 1 GiB) tetap diterima
// dari file kiriman orang lain (celah K/L, setara celah C pada XUE3).
func (p PasswordParams) costTooHigh(maxMemLog2 int) bool {
	return p.MemLog2 > maxMemLog2 || uint64(p.Passes)<<uint(p.MemLog2) > 2<<uint(maxMemLog2)
}
