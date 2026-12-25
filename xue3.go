package xueue

// XUE3 / XRC3: mode standar. Semua kerahasiaan dan keaslian dipegang primitif yang sudah diaudit luas:
// AES-256-GCM, HKDF-SHA-512, SHA-512, SHA3-256, Argon2id (RFC 9106), X25519 + ML-KEM-768. XUE-AE2 hanya lapisan
// tambahan opsional di DALAM AES-256-GCM: bila XUE-P ternyata lemah, keamanan tetap sama dengan AES-256-GCM.
// Referensi: tools/xueue_std.py. Spesifikasi: SPEC.md bagian 16.

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

const (
	stdFPad    = 1
	stdFPw     = 2
	stdFXue    = 4
	stdHdrLen  = 80
	stdMinPad  = 512
	rc3Stanza  = 32 + 1088 + 48
	stdMaxLog2 = 24
)

// StdOptions: pengaturan XUE3. Nilai nol = default.
type StdOptions struct {
	Level     int      // 1..6, default 3 (interval pivot kunci; level 6: pivot tiap potongan, padding, cek ulang)
	Pad       bool     // padding Padmé (otomatis di level 6)
	XueLayer  bool     // tambahkan lapisan XUE-AE2 di dalam AES-256-GCM
	Verify    bool     // dekripsi ulang tiap potongan sebelum ditulis (otomatis di level 6)
	Log2Chunk int      // ukuran potongan 2^n byte, 10..24, default 16
	AD        [][]byte // data terasosiasi (banyak bagian)
	MinLevel  int      // pembaca: tolak file dengan level di bawah ini
}

func (o *StdOptions) get() StdOptions {
	var d StdOptions
	if o != nil {
		d = *o
	}
	if d.Level == 0 {
		d.Level = 3
	}
	if d.Log2Chunk == 0 {
		d.Log2Chunk = 16
	}
	if d.Level == 6 {
		d.Pad, d.Verify = true, true
	}
	return d
}

var (
	errStdFormat = errors.New("xueue: file XUE3 rusak atau dimanipulasi")
	errStdParams = errors.New("xueue: parameter XUE3 tidak sah")
)

type stdKeys struct {
	k, kx  []byte
	commit []byte
}

func deriveStd(master, h16, salt []byte, xue bool) (out stdKeys) {
	secretDo(func() {
		prk := hkdfExtract(salt, master)
		out.k = hkdfExpand(prk, cat([]byte("XUE3/key"), h16), 32)
		out.commit = hkdfExpand(prk, cat([]byte("XUE3/commit"), h16), 32)
		if xue {
			out.kx = hkdfExpand(prk, cat([]byte("XUE3/xue"), h16), 32)
		}
		wipeBytes(prk)
	})
	return
}

func stdADDigest(hdr80 []byte, parts [][]byte) []byte {
	s := sha512.Sum512(cat(hdr80, JoinAD(parts...)))
	return s[:32]
}

type stdChain struct {
	k, kx    *lockedKey
	interval uint64
	rounds   int
	es       cipher.AEAD
	ex       *aead2
}

func newStdChain(k stdKeys, level int) *stdChain {
	lp, _ := SecureLevelParams(level)
	c := &stdChain{k: newLockedKey(k.k), interval: uint64(lp.PivotEvery), rounds: lp.Rounds}
	if k.kx != nil {
		c.kx = newLockedKey(k.kx)
	}
	return c
}

func (c *stdChain) chunk(i uint64) {
	if i%c.interval != 0 {
		return
	}
	secretDo(func() {
		if i > 0 {
			c.k.replace(hkdfExpand(c.k.b, []byte("XUE3/pivot"), 32))
			if c.kx != nil {
				c.kx.replace(hkdfExpand(c.kx.b, []byte("XUE3/xpivot"), 32))
			}
		}
		es := hkdfExpand(c.k.b, []byte("XUE3/enc"), 32)
		c.es = newGCM(es)
		wipeBytes(es)
		if c.kx != nil {
			if c.ex != nil {
				c.ex.k = [4]uint64{}
			}
			ex := hkdfExpand(c.kx.b, []byte("XUE3/xenc"), 32)
			c.ex = newAEAD2(ex, c.rounds)
			wipeBytes(ex)
		}
	})
}

func (c *stdChain) wipe() {
	c.k.free()
	if c.kx != nil {
		c.kx.free()
	}
	if c.ex != nil {
		c.ex.k = [4]uint64{}
	}
	c.es = nil
}

func stdNonces(i uint64, last bool) (n12 [12]byte, n16 [16]byte) {
	binary.BigEndian.PutUint64(n12[:], i)
	binary.BigEndian.PutUint64(n16[:], i)
	if last {
		n12[8], n16[8] = 1, 1
	}
	return
}

func stdHeader(o StdOptions, flags byte, a Argon2Params) []byte {
	h := make([]byte, 16)
	copy(h, "XUE3")
	h[4], h[5], h[6], h[7] = 1, byte(o.Level), byte(o.Log2Chunk), flags
	if flags&stdFPw != 0 {
		h[8], h[9], h[10] = byte(a.Time), a.Parallelism, byte(bits.TrailingZeros32(a.MemoryKiB))
	}
	return h
}

// ---------------------------------------------------------------- penulis

// StdWriter mengenkripsi aliran ke format XUE3. Close WAJIB dipanggil.
type StdWriter struct {
	w       io.Writer
	ch      *stdChain
	adg     []byte
	c       int
	pad     bool
	verify  bool
	buf     []byte
	written uint64
	i       uint64
	closed  bool
	err     error
}

func newStdWriter(w io.Writer, master, salt []byte, o StdOptions, flags byte, a Argon2Params, extraAD []byte) (*StdWriter, error) {
	if o.Level < 1 || o.Level > 6 || o.Log2Chunk < 10 || o.Log2Chunk > stdMaxLog2 || len(master) != 32 || len(salt) != 32 {
		return nil, errStdParams
	}
	if o.Pad {
		flags |= stdFPad
	}
	if o.XueLayer {
		flags |= stdFXue
	}
	h16 := stdHeader(o, flags, a)
	k := deriveStd(master, h16, salt, flags&stdFXue != 0)
	hdr := cat(h16, salt, k.commit)
	ad := o.AD
	if extraAD != nil {
		ad = append([][]byte{extraAD}, o.AD...)
	}
	s := &StdWriter{w: w, ch: newStdChain(k, o.Level), adg: stdADDigest(hdr, ad), c: 1 << o.Log2Chunk,
		pad: flags&stdFPad != 0, verify: o.Verify}
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	return s, nil
}

func randSalt() ([]byte, error) {
	s := make([]byte, 32)
	_, err := rand.Read(s)
	return s, err
}

// NewStdWriter: XUE3 dengan kunci 32 byte.
func NewStdWriter(w io.Writer, key []byte, opts *StdOptions) (*StdWriter, error) {
	salt, err := randSalt()
	if err != nil {
		return nil, err
	}
	return newStdWriter(w, key, salt, opts.get(), 0, Argon2Params{}, nil)
}

// stdMaxArgonTime: batas putaran Argon2id (sama seperti XPW1). Pembaca juga membatasi kerja total
// Time*MemoryKiB <= 4*maxMemKiB, supaya file jahat tidak bisa meminta 1 GiB x 255 putaran (celah rantai C).
const stdMaxArgonTime = 16

func validArgonHeader(a Argon2Params) bool {
	return a.Time >= 1 && a.Time <= stdMaxArgonTime && a.Parallelism >= 1 && a.MemoryKiB >= 8*uint32(a.Parallelism) &&
		a.MemoryKiB&(a.MemoryKiB-1) == 0 && a.MemoryKiB <= 1<<30
}

// NewStdPasswordWriter: XUE3 dengan password lewat Argon2id. MemoryKiB harus pangkat dua (disimpan sebagai log2).
func NewStdPasswordWriter(w io.Writer, password []byte, a Argon2Params, opts *StdOptions) (*StdWriter, error) {
	if !validArgonHeader(a) {
		return nil, errArgon
	}
	salt, err := randSalt()
	if err != nil {
		return nil, err
	}
	master, err := Argon2id(password, salt, nil, nil, a, 32)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(master)
	return newStdWriter(w, master, salt, opts.get(), stdFPw, a, nil)
}

func (s *StdWriter) emit(frame []byte, last bool) error {
	s.ch.chunk(s.i)
	n12, n16 := stdNonces(s.i, last)
	inner := frame
	if s.ch.ex != nil {
		inner = s.ch.ex.Seal(nil, n16[:], frame, s.adg)
	}
	ct := s.ch.es.Seal(nil, n12[:], inner, s.adg)
	if s.verify {
		in2, err := s.ch.es.Open(nil, n12[:], ct, s.adg)
		if err == nil && s.ch.ex != nil {
			in2, err = s.ch.ex.Open(nil, n16[:], in2, s.adg)
		}
		if err != nil || subtle.ConstantTimeCompare(in2, frame) != 1 {
			return ErrFaultDetected
		}
	}
	s.i++
	_, err := s.w.Write(ct)
	return err
}

func stdFrame(data []byte, framed int) []byte {
	f := make([]byte, framed)
	binary.LittleEndian.PutUint32(f, uint32(len(data)))
	copy(f[4:], data)
	return f
}

// Write mengenkripsi data. Potongan penuh langsung dikirim; sisanya ditahan sampai Close.
func (s *StdWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, ErrChannelClosed
	}
	if s.err != nil {
		return 0, s.err
	}
	s.buf = append(s.buf, p...)
	s.written += uint64(len(p))
	d := s.c - 4
	for len(s.buf) >= d {
		if s.err = s.emit(stdFrame(s.buf[:d], s.c), false); s.err != nil {
			return len(p), s.err
		}
		s.buf = s.buf[d:]
	}
	return len(p), nil
}

// Close mengirim potongan terakhir (dan padding) lalu menghapus kunci.
func (s *StdWriter) Close() error {
	if s.closed {
		return s.err
	}
	s.closed = true
	defer s.ch.wipe()
	if s.err != nil {
		return s.err
	}
	d := uint64(s.c - 4)
	tl := len(s.buf)
	fl := 4 + tl
	var padChunks []int
	if s.pad {
		F := (s.written/d)*uint64(s.c) + uint64(fl)
		target := Padme(F)
		if target < stdMinPad {
			target = stdMinPad
		}
		extra := int(target - F)
		add := s.c - fl
		if extra < add {
			add = extra
		}
		fl += add
		extra -= add
		for extra > 0 {
			n := extra
			if n > s.c {
				n = s.c
			}
			if n < 4 {
				n = 4
			}
			padChunks = append(padChunks, n)
			extra -= n
		}
	}
	if s.err = s.emit(stdFrame(s.buf, fl), len(padChunks) == 0); s.err != nil {
		return s.err
	}
	for k, n := range padChunks {
		if s.err = s.emit(make([]byte, n), k == len(padChunks)-1); s.err != nil {
			return s.err
		}
	}
	return nil
}

// ---------------------------------------------------------------- pembaca

// StdReader membuka file XUE3.
type StdReader struct {
	br      *bufio.Reader
	ch      *stdChain
	adg     []byte
	c, ovh  int
	padFlag bool
	level   int
	i       uint64
	short   bool
	done    bool
	out     []byte
	err     error
}

// Level: level file.
func (s *StdReader) Level() int { return s.level }

func openStd(r io.Reader, opts *StdOptions, masterFor func(h16, salt []byte) ([]byte, error), extraAD []byte) (*StdReader, error) {
	o := opts.get()
	br := bufioOf(r)
	hdr := make([]byte, stdHdrLen)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, errStdFormat
	}
	h16, salt, commit := hdr[:16], hdr[16:48], hdr[48:80]
	level, log2c, flags := int(h16[5]), int(h16[6]), h16[7]
	if string(h16[:4]) != "XUE3" || h16[4] != 1 || level < 1 || level > 6 || log2c < 10 || log2c > stdMaxLog2 ||
		flags&^7 != 0 || subtle.ConstantTimeCompare(h16[11:], make([]byte, 5)) != 1 {
		return nil, errStdFormat
	}
	if flags&stdFPw == 0 && (h16[8]|h16[9]|h16[10]) != 0 {
		return nil, errStdFormat
	}
	if level < opts.get().MinLevel {
		return nil, ErrLevelTooLow
	}
	master, err := masterFor(h16, salt)
	if err != nil {
		return nil, err
	}
	k := deriveStd(master, h16, salt, flags&stdFXue != 0)
	wipeBytes(master)
	if subtle.ConstantTimeCompare(k.commit, commit) != 1 {
		wipeBytes(k.k)
		wipeBytes(k.kx)
		return nil, ErrWrongKey
	}
	ad := o.AD
	if extraAD != nil {
		ad = append([][]byte{extraAD}, o.AD...)
	}
	s := &StdReader{br: br, ch: newStdChain(k, level), adg: stdADDigest(hdr, ad), c: 1 << log2c, ovh: 16,
		padFlag: flags&stdFPad != 0, level: level}
	if flags&stdFXue != 0 {
		s.ovh += TagSize
	}
	return s, nil
}

// NewStdReader membuka XUE3 dengan kunci 32 byte (ErrWrongKey bila kunci salah).
func NewStdReader(r io.Reader, key []byte, opts *StdOptions) (*StdReader, error) {
	return openStd(r, opts, func(h16, _ []byte) ([]byte, error) {
		if h16[7]&stdFPw != 0 {
			return nil, errors.New("xueue: file ini dienkripsi dengan password")
		}
		if len(key) != 32 {
			return nil, errStdParams
		}
		return append([]byte(nil), key...), nil
	}, nil)
}

// NewStdPasswordReader membuka XUE3 berpassword. maxMemKiB membatasi memori Argon2id yang boleh diminta file
// (0 = 1 GiB), supaya file jahat tidak bisa menghabiskan memori.
func NewStdPasswordReader(r io.Reader, password []byte, maxMemKiB uint32, opts *StdOptions) (*StdReader, error) {
	if maxMemKiB == 0 {
		maxMemKiB = 1 << 20
	}
	sr, err := openStd(r, opts, func(h16, salt []byte) ([]byte, error) {
		if h16[7]&stdFPw == 0 {
			return nil, errors.New("xueue: file ini tidak memakai password")
		}
		if h16[10] > 30 {
			return nil, errStdFormat
		}
		a := Argon2Params{Time: uint32(h16[8]), Parallelism: h16[9], MemoryKiB: 1 << h16[10]}
		if a.Time > stdMaxArgonTime {
			return nil, ErrPasswordCost
		}
		if !validArgonHeader(a) {
			return nil, errStdFormat
		}
		if a.MemoryKiB > maxMemKiB || uint64(a.Time)*uint64(a.MemoryKiB) > 4*uint64(maxMemKiB) {
			return nil, ErrPasswordCost
		}
		return Argon2id(password, salt, nil, nil, a, 32)
	}, nil)
	if err == ErrWrongKey {
		err = ErrWrongPassword
	}
	return sr, err
}

func (s *StdReader) next() error {
	ct := make([]byte, s.c+s.ovh)
	n, err := io.ReadFull(s.br, ct)
	last := false
	switch {
	case err == io.ErrUnexpectedEOF || err == io.EOF:
		last = true
	case err != nil:
		return err
	default:
		if _, perr := s.br.Peek(1); perr == io.EOF {
			last = true
		}
	}
	ct = ct[:n]
	if n < 4+s.ovh {
		return errStdFormat
	}
	s.ch.chunk(s.i)
	n12, n16 := stdNonces(s.i, last)
	inner, err := s.ch.es.Open(ct[:0], n12[:], ct, s.adg)
	if err != nil {
		return errStdFormat
	}
	frame := inner
	if s.ch.ex != nil {
		if frame, err = s.ch.ex.Open(inner[:0], n16[:], inner, s.adg); err != nil {
			return errStdFormat
		}
	}
	dl := int(binary.LittleEndian.Uint32(frame))
	if dl > len(frame)-4 {
		return errStdFormat
	}
	var nz byte
	for _, b := range frame[4+dl:] {
		nz |= b
	}
	if nz != 0 || (s.short && (dl != 0 || !s.padFlag)) {
		return errStdFormat
	}
	if dl < s.c-4 {
		s.short = true
	}
	s.out = frame[4 : 4+dl]
	s.i++
	if last {
		s.done = true
		s.ch.wipe()
	}
	return nil
}

// Read mengembalikan plaintext yang sudah terautentikasi. Galat => buang semua keluaran.
func (s *StdReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		if s.err = s.next(); s.err != nil {
			s.ch.wipe()
			return 0, s.err
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// ---------------------------------------------------------------- XRC3: kunci publik

func rc3KEK(ssM, ssX, ep, pkx []byte) []byte {
	k := sha3.Sum256(cat(ssM, ssX, ep, pkx, []byte("XRC3/kek")))
	return k[:]
}

func aesGCMRaw(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// NewStdRecipientWriter: XRC3, satu file untuk banyak penerima (X25519 + ML-KEM-768, penggabung SHA3-256).
func NewStdRecipientWriter(w io.Writer, to []*RecipientPublicKey, opts *StdOptions) (*StdWriter, error) {
	if len(to) < 1 || len(to) > 64 {
		return nil, errors.New("xueue: penerima harus 1..64")
	}
	fk := make([]byte, 32)
	if _, err := rand.Read(fk); err != nil {
		return nil, err
	}
	defer wipeBytes(fk)
	hdr := []byte{'X', 'R', 'C', '3', 1, byte(len(to)), 0, 0}
	for _, r := range to {
		e, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ssX, err := e.ECDH(r.x)
		if err != nil {
			return nil, err
		}
		ssM, ct := r.m.Encapsulate()
		ep := e.PublicKey().Bytes()
		kek := rc3KEK(ssM, ssX, ep, r.x.Bytes())
		wrap := aesGCMRaw(kek).Seal(nil, make([]byte, 12), fk, []byte("XRC3/wrap"))
		wipeBytes(ssM)
		wipeBytes(ssX)
		wipeBytes(kek)
		hdr = append(hdr, cat(ep, ct, wrap)...)
	}
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}
	salt, err := randSalt()
	if err != nil {
		return nil, err
	}
	return newStdWriter(w, fk, salt, opts.get(), 0, Argon2Params{}, hdr)
}

// NewStdRecipientReader membuka XRC3 dengan kunci privat penerima (ErrNotRecipient bila bukan untuknya).
func NewStdRecipientReader(r io.Reader, k *RecipientPrivateKey, opts *StdOptions) (*StdReader, error) {
	br := bufioOf(r)
	h := make([]byte, 8)
	if _, err := io.ReadFull(br, h); err != nil || string(h[:4]) != "XRC3" || h[4] != 1 || h[5] < 1 || h[5] > 64 || h[6]|h[7] != 0 {
		return nil, errStdFormat
	}
	st := make([]byte, int(h[5])*rc3Stanza)
	if _, err := io.ReadFull(br, st); err != nil {
		return nil, errStdFormat
	}
	hdr := cat(h, st)
	pkx := k.x.PublicKey().Bytes()
	var fk []byte
	for i := 0; i < int(h[5]) && fk == nil; i++ {
		s := st[i*rc3Stanza:]
		ep, ct, wrap := s[:32], s[32:1120], s[1120:rc3Stanza]
		epk, err := ecdh.X25519().NewPublicKey(ep)
		if err != nil {
			continue
		}
		ssX, err := k.x.ECDH(epk)
		if err != nil {
			continue
		}
		ssM, err := k.m.Decapsulate(ct)
		if err != nil {
			continue
		}
		kek := rc3KEK(ssM, ssX, ep, pkx)
		if p, err := aesGCMRaw(kek).Open(nil, make([]byte, 12), wrap, []byte("XRC3/wrap")); err == nil {
			fk = p
		}
		wipeBytes(ssM)
		wipeBytes(ssX)
		wipeBytes(kek)
	}
	if fk == nil {
		return nil, ErrNotRecipient
	}
	return openStd(br, opts, func(h16, _ []byte) ([]byte, error) {
		if h16[7]&stdFPw != 0 {
			return nil, errStdFormat
		}
		return fk, nil
	}, hdr)
}
