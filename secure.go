package xueue

// XUE2: format keamanan tinggi. Lihat tools/xueue_secure.py (sumber kebenaran) untuk spesifikasi lengkap.
//
//	H12        = "XUE2" | versi 1 | level (1..6) | log2 potongan | flag | mlog | putaran | 0 | 0
//	              flag bit0 = padding Padme, bit1 = password (mlog/putaran = parameter KDF; selain itu 0)
//	file       = H12 || salt (32) || commitX (32) || commitS (32)          (biasa)
//	           = salt (32) || (H12 || commitX || commitS) XOR mask          (siluman: semua byte terlihat acak)
//	rantai X   : K0x = XUE-MAC(master, "XUE2/kdf" || H12 || salt), lalu pivot/enc dengan XUE-MAC
//	rantai S   : PRK = HKDF-Extract-SHA-512(salt, master), K0s = HKDF-Expand(PRK, "XUE2/aes" || H12, 32),
//	             lalu pivot/enc dengan HKDF-Expand-SHA-512. Tidak memakai Xueue sama sekali.
//	commit     = XUE-MAC(K0x, "XUE2/commit") || HKDF-Expand(PRK, "XUE2/commit" || H12, 32)
//	mask       = HKDF-Expand(PRK, "XUE2/mask", 76)
//	AD         = XUE-H-256(HC || JoinAD) untuk lapisan dalam, SHA-512(HC || JoinAD)[:32] untuk lapisan luar
//	potongan i = AES-256-GCM(encS_e, n12_i, adS, XUE-AE2(encX_e, n16_i, adX, terbingkai_i))
//	terbingkai = uint32 LE panjang data || data || nol
//
// Kaskade: kerahasiaan dan keaslian bertahan selama SALAH SATU dari XUE-AE2 atau AES-256-GCM aman, karena kedua
// lapisan memakai kunci dari rantai yang terpisah total.

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	FormatXUE2 = "XUE2" // keamanan tinggi: kaskade, padding, level 1..6
	FormatXRC2 = "XRC2" // kunci publik versi keamanan tinggi

	secureHeaderSize   = 12 + 32 + 64
	secureChunkOverhd  = TagSize + 16
	flagPad            = 1
	flagPassword       = 2
	minPadded          = 512
	pbkdf2Iterations   = 210000
	DefaultSecureLevel = 4
)

// levels2: level XUE2 (1..5 sama dengan XUE1, ditambah level 6 paranoid).
var levels2 = [...]Level{0: {}, 1: {1024, 24}, 2: {256, 24}, 3: {64, 24}, 4: {16, 28}, 5: {1, 32}, 6: {1, 48}}

// SecureLevelParams mengembalikan parameter level XUE2 n (1..6).
func SecureLevelParams(n int) (Level, bool) {
	if n < 1 || n >= len(levels2) {
		return Level{}, false
	}
	return levels2[n], true
}

var (
	// ErrFaultDetected: cek ulang setelah enkripsi menemukan ciphertext yang tidak terdekripsi kembali ke
	// plaintext (kesalahan perangkat keras/memori atau serangan fault). Tidak ada keluaran yang boleh dipakai.
	ErrFaultDetected = errors.New("xueue: cek ulang setelah enkripsi gagal (fault terdeteksi), keluaran dibatalkan")
	errSecureHeader  = errors.New("xueue: header XUE2 tidak dikenali (bukan XUE2, atau key/password salah untuk file siluman)")
)

// SecureOptions mengatur XUE2. Nilai nol berarti default.
type SecureOptions struct {
	Level     int      // 1..6, default 4. Level 6 memaksa Pad dan Verify.
	MinLevel  int      // pembaca menolak file dengan level di bawah ini
	AD        [][]byte // associated data banyak bagian
	Pad       bool     // padding Padme: ukuran file hanya membocorkan O(log log n) bit
	Stealth   bool     // siluman: tidak ada penanda, setiap byte file terlihat acak; pembaca harus memakai Stealth juga
	Verify    bool     // dekripsi ulang setiap potongan setelah dienkripsi (deteksi fault), ~2x lebih lambat
	Workers   int
	Log2Chunk int
	Rand      io.Reader
}

func (o *SecureOptions) workers() int {
	so := StreamOptions{Workers: o.Workers}
	return so.workers()
}

// Padme mengembalikan panjang setelah padding Padme (Nikitin dkk. 2019): overhead paling banyak ~12%,
// dan panjang hasil hanya membocorkan O(log log n) bit tentang n.
func Padme(n uint64) uint64 {
	if n < 2 {
		return n
	}
	e := uint64(63 - lzc64(n))
	s := uint64(64 - lzc64(e))
	mask := uint64(1)<<(e-s) - 1
	return (n + mask) &^ mask
}

func lzc64(x uint64) int {
	n := 0
	for i := 63; i >= 0 && x>>uint(i)&1 == 0; i-- {
		n++
	}
	return n
}

func hkdfExtract(salt, ikm []byte) []byte {
	prk, _ := hkdf.Extract(sha512.New, ikm, salt)
	return prk
}

func hkdfExpand(prk []byte, info []byte, n int) []byte {
	out, err := hkdf.Expand(sha512.New, prk, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

func newGCM(key []byte) cipher.AEAD {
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

func xmac(key []byte, label string, data []byte) []byte {
	m := newMACP(pfxXUE, key, 32)
	m.Write([]byte(label))
	m.Write(data)
	return m.Sum(nil)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// ---------------------------------------------------------------- XUE-PWKDF-id

// pwkdfID: gaya Argon2id. Separuh pertama putaran pertama memakai indeks dari salt saja (tahan cache-timing),
// sisanya memakai indeks dari isi blok sebelumnya (tahan trade-off waktu-memori seperti Argon2d).
func pwkdfID(password, salt []byte, mlog, passes int) []byte {
	m := 1 << mlog
	x := NewXOF()
	x.Write([]byte("XUE-PWKDF-id"))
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
	wipeBytes(h[:])
	ix := NewXOF()
	ix.Write([]byte("XUE-PWKDF-id/idx"))
	ix.Write(salt)
	var ib [4096]byte
	pos := len(ib)
	nextIdx := func() uint32 {
		if pos == len(ib) {
			ix.Read(ib[:])
			pos = 0
		}
		v := binary.LittleEndian.Uint32(ib[pos:])
		pos += 4
		return v
	}
	nextIdx() // j = 0 dan 1 tidak dihitung di putaran 0
	nextIdx()
	for p := 0; p < passes; p++ {
		start := 0
		if p == 0 {
			start = 2
		}
		for j := start; j < m; j++ {
			prev := &B[(j-1+m)&(m-1)]
			var rj uint32
			if p == 0 && j < m/2 {
				rj = nextIdx()
			} else {
				rj = uint32(prev[0])
			}
			var ref int
			if p == 0 {
				ref = int(rj % uint32(j))
			} else {
				ref = int(rj % uint32(m))
			}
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
	o.Write([]byte("XUE-PWKDF-id/out"))
	o.Write(last[:])
	out := make([]byte, 32)
	o.Read(out)
	return out
}

// securePasswordMaster: HKDF-SHA-512(XUE-PWKDF-id || PBKDF2-HMAC-SHA-512): kuat selama salah satu KDF kuat.
func securePasswordMaster(password, salt []byte, p PasswordParams) (out []byte) {
	secretDo(func() { out = securePasswordMasterInner(password, salt, p) })
	return
}

func securePasswordMasterInner(password, salt []byte, p PasswordParams) []byte {
	a := pwkdfID(password, salt, p.MemLog2, p.Passes)
	b, err := pbkdf2.Key(sha512.New, string(password), salt, pbkdf2Iterations, 32)
	if err != nil {
		panic(err)
	}
	ikm := cat(a, b)
	out, _ := hkdf.Key(sha512.New, ikm, salt, string(cat([]byte("XUE2/pw"), []byte{byte(p.MemLog2), byte(p.Passes)})), 32)
	wipeBytes(a)
	wipeBytes(b)
	wipeBytes(ikm)
	return out
}

// ---------------------------------------------------------------- kunci dan header

type secureKeys struct {
	k0x, k0s []byte
	commit   []byte // 64
	mask     []byte // 76
}

func deriveSecure(master, h12, salt []byte) (k secureKeys) {
	secretDo(func() { prepareStack(); k = deriveSecureInner(master, h12, salt) })
	return
}

func deriveSecureInner(master, h12, salt []byte) secureKeys {
	defer burnStack()
	prk := hkdfExtract(salt, master)
	k := secureKeys{
		k0x:  xmac(master, "XUE2/kdf", cat(h12, salt)),
		k0s:  hkdfExpand(prk, cat([]byte("XUE2/aes"), h12), 32),
		mask: hkdfExpand(prk, []byte("XUE2/mask"), 76),
	}
	k.commit = cat(xmac(k.k0x, "XUE2/commit", nil), hkdfExpand(prk, cat([]byte("XUE2/commit"), h12), 32))
	wipeBytes(prk)
	return k
}

func secureAD(hc []byte, parts [][]byte) (adx, ads []byte) {
	j := JoinAD(parts...)
	d := newDigest(32, Rounds)
	d.Write(hc)
	d.Write(j)
	h := sha512.New()
	h.Write(hc)
	h.Write(j)
	return d.Sum(nil), h.Sum(nil)[:32]
}

// dualRatchet: dua rantai kunci terpisah (XUE-MAC dan HKDF-SHA-512) dengan pivot bersama.
type dualRatchet struct {
	kx, ks   *lockedKey // kunci rantai di arena terkunci
	encX     *aead2
	encS     cipher.AEAD
	interval uint64
	rounds   int
	next     uint64
	retired  []*aead2
}

func (d *dualRatchet) forChunk(i uint64) (ax *aead2, as cipher.AEAD) {
	secretDo(func() { prepareStack(); ax, as = d.forChunkInner(i) })
	return
}

func (d *dualRatchet) forChunkInner(i uint64) (*aead2, cipher.AEAD) {
	defer burnStack()
	if i != d.next {
		panic("xueue: ratchet harus maju berurutan")
	}
	d.next++
	if i%d.interval == 0 {
		if i > 0 {
			d.kx.replace(xmac(d.kx.b, "XUE2/pivot", nil))
			d.ks.replace(hkdfExpand(d.ks.b, []byte("XUE2/pivot"), 32))
			if d.encX != nil {
				d.retired = append(d.retired, d.encX)
			}
		}
		ex := xmac(d.kx.b, "XUE2/enc", nil)
		es := hkdfExpand(d.ks.b, []byte("XUE2/enc"), 32)
		d.encX = newAEAD2(ex, d.rounds)
		d.encS = newGCM(es) // catatan: status internal AES di pustaka standar tidak bisa dihapus
		wipeBytes(ex)
		wipeBytes(es)
	}
	return d.encX, d.encS
}

func (d *dualRatchet) retire() {
	for i, a := range d.retired {
		a.k = [4]uint64{}
		d.retired[i] = nil
	}
	d.retired = d.retired[:0]
}

func (d *dualRatchet) wipe() {
	d.retire()
	d.kx.free()
	d.ks.free()
	if d.encX != nil {
		d.encX.k = [4]uint64{}
	}
	d.encS = nil
}

func secureNonces(i uint64, last bool) (n16 [16]byte, n12 [12]byte) {
	binary.BigEndian.PutUint64(n16[:], i)
	binary.BigEndian.PutUint64(n12[:], i)
	if last {
		n16[8], n12[8] = 1, 1
	}
	return
}

// faultInject: hanya untuk tes (mensimulasikan bit yang terbalik di memori setelah enkripsi). Selalu nil di program.
var faultInject func(ct []byte)

type secJob struct {
	ax     *aead2
	as     cipher.AEAD
	i      uint64
	last   bool
	in     []byte // seal: terbingkai; open: ciphertext
	out    []byte
	ok     bool
	open   bool
	verify bool
	inner  []byte // scratch
}

func runSecJobs(jobs []secJob, adx, ads []byte, w int) {
	do := func(j *secJob) {
		defer burnStack()
		n16, n12 := secureNonces(j.i, j.last)
		if j.open {
			inner, err := j.as.Open(j.inner[:0], n12[:], j.in, ads)
			if err != nil || len(inner) < TagSize {
				j.ok = false
				return
			}
			c := inner[:len(inner)-TagSize]
			j.ok = j.ax.openInto(j.out[:len(c)], n16[:], c, inner[len(c):], adx)
			j.out = j.out[:len(c)]
			return
		}
		inner := j.inner[:len(j.in)+TagSize]
		j.ax.sealInto(inner, n16[:], j.in, adx)
		j.out = j.as.Seal(j.out[:0], n12[:], inner, ads)
		j.ok = true
		if faultInject != nil {
			faultInject(j.out)
		}
		if j.verify { // dekripsi ulang dan bandingkan: menangkap fault sebelum ciphertext dilepas
			chk, err := j.as.Open(nil, n12[:], j.out, ads)
			if err != nil || !bytes.Equal(chk, inner) {
				j.ok = false
				return
			}
			pt := make([]byte, len(j.in))
			if !j.ax.openInto(pt, n16[:], chk[:len(j.in)], chk[len(j.in):], adx) || !bytes.Equal(pt, j.in) {
				j.ok = false
			}
		}
	}
	if w > len(jobs) {
		w = len(jobs)
	}
	if w <= 1 {
		secretDo(func() {
			prepareStack()
			for i := range jobs {
				do(&jobs[i])
			}
		})
		return
	}
	var wg sync.WaitGroup
	for g := 0; g < w; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			secretDo(func() {
				prepareStack() // stack tumbuh sekarang, sebelum ada kunci di stack
				for i := g; i < len(jobs); i += w {
					do(&jobs[i])
				}
			})
		}(g)
	}
	wg.Wait()
}

// ---------------------------------------------------------------- penulis

// SecureWriter mengenkripsi ke XUE2. Close WAJIB dipanggil (menulis potongan terakhir dan padding).
type SecureWriter struct {
	w       io.Writer
	rat     dualRatchet
	adx     []byte
	ads     []byte
	c, d    int // ukuran potongan terbingkai dan data per potongan
	batch   int
	workers int
	pad     bool
	verify  bool
	pending []byte
	total   uint64 // byte data yang ditulis
	idx     uint64
	jobs    []secJob
	bufs    [][]byte
	err     error
	closed  bool
}

func secureHeader(level, log2 int, flags byte, p PasswordParams) []byte {
	h := make([]byte, 12)
	copy(h, FormatXUE2)
	h[4], h[5], h[6], h[7], h[8], h[9] = 1, byte(level), byte(log2), flags, byte(p.MemLog2), byte(p.Passes)
	return h
}

func newSecureWriter(w io.Writer, master []byte, salt []byte, pw PasswordParams, opts *SecureOptions, extraAD []byte) (*SecureWriter, error) {
	var o SecureOptions
	if opts != nil {
		o = *opts
	}
	if o.Level == 0 {
		o.Level = DefaultSecureLevel
	}
	lv, ok := SecureLevelParams(o.Level)
	if !ok {
		return nil, errors.New("xueue: level XUE2 harus 1..6")
	}
	if o.Level == 6 {
		o.Pad, o.Verify = true, true
	}
	if o.Log2Chunk == 0 {
		o.Log2Chunk = defaultLog2Chunk
	}
	if o.Log2Chunk < 10 || o.Log2Chunk > 24 {
		return nil, errors.New("xueue: Log2Chunk harus 10..24")
	}
	var flags byte
	if o.Pad {
		flags |= flagPad
	}
	if pw != (PasswordParams{}) {
		flags |= flagPassword
	}
	h12 := secureHeader(o.Level, o.Log2Chunk, flags, pw)
	k := deriveSecure(master, h12, salt)
	hc := cat(h12, salt, k.commit)
	var prefix []byte
	if o.Stealth {
		masked := cat(h12, k.commit)
		subtle.XORBytes(masked, masked, k.mask)
		prefix = cat(salt, masked)
	} else {
		prefix = hc
	}
	if _, err := w.Write(prefix); err != nil {
		return nil, err
	}
	ad := o.AD
	if extraAD != nil {
		ad = append([][]byte{extraAD}, ad...)
	}
	adx, ads := secureAD(hc, ad)
	c := 1 << o.Log2Chunk
	workers := o.workers()
	s := &SecureWriter{
		w: w, adx: adx, ads: ads, c: c, d: c - 4, workers: workers, pad: o.Pad, verify: o.Verify,
		batch: batchFor(workers, c+secureChunkOverhd),
		rat:   dualRatchet{kx: newLockedKey(k.k0x), ks: newLockedKey(k.k0s), interval: uint64(lv.PivotEvery), rounds: lv.Rounds},
	}
	wipeBytes(k.mask)
	return s, nil
}

// NewSecureWriter membuat penulis XUE2 dengan master key 32 byte.
func NewSecureWriter(w io.Writer, key []byte, opts *SecureOptions) (*SecureWriter, error) {
	if len(key) != KeySize {
		return nil, errors.New("xueue: key harus 32 byte")
	}
	salt, err := secureSalt(opts)
	if err != nil {
		return nil, err
	}
	return newSecureWriter(w, key, salt, PasswordParams{}, opts, nil)
}

func secureSalt(opts *SecureOptions) ([]byte, error) {
	rnd := io.Reader(rand.Reader)
	if opts != nil && opts.Rand != nil {
		rnd = opts.Rand
	}
	salt := make([]byte, 32)
	_, err := io.ReadFull(rnd, salt)
	return salt, err
}

// emit mengenkripsi potongan dengan panjang data dl[k] dan panjang terbingkai fl[k], mengambil data dari pending.
func (s *SecureWriter) emit(dl, fl []int, lastAt int) error {
	s.jobs = s.jobs[:0]
	for len(s.bufs) < len(dl) {
		s.bufs = append(s.bufs, nil)
	}
	off := 0
	for k := range dl {
		b := s.bufs[k]
		if cap(b) < fl[k]+secureChunkOverhd {
			b = make([]byte, 0, s.c+secureChunkOverhd)
		}
		framed := b[:fl[k]]
		binary.LittleEndian.PutUint32(framed, uint32(dl[k]))
		copy(framed[4:], s.pending[off:off+dl[k]])
		clear(framed[4+dl[k]:])
		off += dl[k]
		ax, as := s.rat.forChunk(s.idx)
		s.jobs = append(s.jobs, secJob{ax: ax, as: as, i: s.idx, last: k == lastAt, in: framed,
			out: make([]byte, 0, fl[k]+secureChunkOverhd), inner: make([]byte, fl[k]+TagSize), verify: s.verify})
		s.bufs[k] = b
		s.idx++
	}
	runSecJobs(s.jobs, s.adx, s.ads, s.workers)
	s.rat.retire()
	for k := range s.jobs {
		if !s.jobs[k].ok {
			return ErrFaultDetected
		}
	}
	for k := range s.jobs {
		if _, err := s.w.Write(s.jobs[k].out); err != nil {
			return err
		}
	}
	for k := range s.jobs { // lepas referensi kunci (AES dan XUE-AE2) supaya cepat bisa dibersihkan GC
		s.jobs[k] = secJob{}
	}
	s.pending = append(s.pending[:0], s.pending[off:]...)
	return nil
}

// Write mengenkripsi p. Potongan penuh dikirim per batch.
func (s *SecureWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("xueue: Write setelah Close")
	}
	if s.err != nil {
		return 0, s.err
	}
	n := len(p)
	full := s.batch * s.d
	for len(p) > 0 {
		c := min(full-len(s.pending), len(p))
		s.pending = append(s.pending, p[:c]...)
		p = p[c:]
		s.total += uint64(c)
		if len(s.pending) == full {
			dl, fl := make([]int, s.batch), make([]int, s.batch)
			for k := range dl {
				dl[k], fl[k] = s.d, s.c
			}
			if s.err = s.emit(dl, fl, -1); s.err != nil {
				return n - len(p), s.err
			}
		}
	}
	return n, nil
}

// Close menulis sisa data, potongan terakhir, dan padding (bila aktif), lalu menghapus kunci.
func (s *SecureWriter) Close() error {
	if s.closed {
		return s.err
	}
	s.closed = true
	defer s.rat.wipe()
	if s.err != nil {
		return s.err
	}
	// tata letak ekor, sama persis dengan frame_layout di referensi Python
	var dl, fl []int
	for len(s.pending)-sum(dl) >= s.d {
		dl, fl = append(dl, s.d), append(fl, s.c)
	}
	r := len(s.pending) - sum(dl)
	dl, fl = append(dl, r), append(fl, 4+r)
	if s.pad {
		D := uint64(s.d)
		F := (s.total/D)*uint64(s.c) + 4 + s.total%D
		T := max(uint64(minPadded), Padme(F))
		extra := T - F
		add := min(extra, uint64(s.c-fl[len(fl)-1]))
		fl[len(fl)-1] += int(add)
		extra -= add
		for extra > 0 {
			n := max(4, min(extra, uint64(s.c)))
			dl, fl = append(dl, 0), append(fl, int(n))
			if n >= extra {
				extra = 0
			} else {
				extra -= n
			}
		}
	}
	// kirim per batch supaya padding besar tidak menumpuk di memori
	for start := 0; start < len(dl); start += s.batch {
		end := min(start+s.batch, len(dl))
		lastAt := -1
		if end == len(dl) {
			lastAt = end - 1 - start
		}
		if s.err = s.emit(dl[start:end], fl[start:end], lastAt); s.err != nil {
			return s.err
		}
	}
	return nil
}

func sum(x []int) int {
	t := 0
	for _, v := range x {
		t += v
	}
	return t
}

// ---------------------------------------------------------------- pembaca

// SecureReader mendekripsi XUE2. Seperti StreamReader: galat di tengah berarti semua keluaran dibuang.
type SecureReader struct {
	r         *bufio.Reader
	rat       dualRatchet
	adx, ads  []byte
	c, full   int
	batch     int
	workers   int
	level     int
	in        []byte
	jobs      []secJob
	outBuf    []byte
	pos       int
	idx       uint64
	seenShort bool
	done      bool
	err       error
}

// Level mengembalikan level file.
func (s *SecureReader) Level() int { return s.level }

func readSecurePrefix(r *bufio.Reader) ([]byte, error) {
	p := make([]byte, secureHeaderSize)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, errSecureHeader
	}
	return p, nil
}

// openSecure: prefix 108 byte sudah dibaca. masterFor menghitung master dari salt (dan h12 bila tidak siluman).
func openSecure(br *bufio.Reader, prefix []byte, stealth bool, masterFor func(salt, h12 []byte) ([]byte, error),
	wantPW bool, opts *SecureOptions, extraAD []byte) (*SecureReader, error) {
	var o SecureOptions
	if opts != nil {
		o = *opts
	}
	var h12, salt, commit []byte
	var master []byte
	var err error
	if stealth {
		salt = prefix[:32]
		if master, err = masterFor(salt, nil); err != nil {
			return nil, err
		}
		mask := hkdfExpand(hkdfExtract(salt, master), []byte("XUE2/mask"), 76)
		plain := make([]byte, 76)
		subtle.XORBytes(plain, prefix[32:], mask)
		h12, commit = plain[:12], plain[12:]
	} else {
		h12, salt, commit = prefix[:12], prefix[12:44], prefix[44:]
	}
	lv, ok := SecureLevelParams(int(h12[5]))
	if string(h12[:4]) != FormatXUE2 || h12[4] != 1 || !ok || h12[6] < 10 || h12[6] > 24 || h12[7]&^3 != 0 || h12[10]|h12[11] != 0 {
		return nil, errSecureHeader
	}
	isPW := h12[7]&flagPassword != 0
	if isPW != wantPW {
		if isPW {
			return nil, errors.New("xueue: file XUE2 ini dienkripsi dengan password")
		}
		return nil, errors.New("xueue: file XUE2 ini dienkripsi dengan kunci, bukan password")
	}
	if !isPW && h12[8]|h12[9] != 0 {
		return nil, errSecureHeader
	}
	if !stealth {
		if master, err = masterFor(salt, h12); err != nil {
			return nil, err
		}
	}
	k := deriveSecure(master, h12, salt)
	wipeBytes(master)
	if subtle.ConstantTimeCompare(k.commit, commit) != 1 {
		if isPW {
			return nil, ErrWrongPassword
		}
		return nil, ErrWrongKey
	}
	if int(h12[5]) < o.MinLevel {
		return nil, ErrLevelTooLow
	}
	hc := cat(h12, salt, commit)
	ad := o.AD
	if extraAD != nil {
		ad = append([][]byte{extraAD}, ad...)
	}
	adx, ads := secureAD(hc, ad)
	c := 1 << h12[6]
	full := c + secureChunkOverhd
	workers := o.workers()
	batch := batchFor(workers, full)
	return &SecureReader{
		r: br, adx: adx, ads: ads, c: c, full: full, batch: batch, workers: workers, level: int(h12[5]),
		rat: dualRatchet{kx: newLockedKey(k.k0x), ks: newLockedKey(k.k0s), interval: uint64(lv.PivotEvery), rounds: lv.Rounds},
		in:  make([]byte, batch*full),
	}, nil
}

func bufioOf(r io.Reader) *bufio.Reader {
	if br, ok := r.(*bufio.Reader); ok && br.Size() >= 1<<17 {
		return br
	}
	return bufio.NewReaderSize(r, 1<<17)
}

// NewSecureReader membuka XUE2 dengan master key 32 byte. Untuk file siluman, opts.Stealth harus true.
func NewSecureReader(r io.Reader, key []byte, opts *SecureOptions) (*SecureReader, error) {
	if len(key) != KeySize {
		return nil, errors.New("xueue: key harus 32 byte")
	}
	br := bufioOf(r)
	prefix, err := readSecurePrefix(br)
	if err != nil {
		return nil, err
	}
	stealth := opts != nil && opts.Stealth
	sr, err := openSecure(br, prefix, stealth, func(_, _ []byte) ([]byte, error) { return bytes.Clone(key), nil }, false, opts, nil)
	if errors.Is(err, errSecureHeader) && stealth {
		return nil, ErrWrongKey // siluman: key salah membuat header acak
	}
	return sr, err
}

func (s *SecureReader) nextBatch() error {
	n, err := io.ReadFull(s.r, s.in)
	eof := false
	switch err {
	case nil:
		if _, perr := s.r.Peek(1); perr == io.EOF {
			eof = true
		} else if perr != nil {
			return perr
		}
	case io.EOF, io.ErrUnexpectedEOF:
		eof = true
	default:
		return err
	}
	data := s.in[:n]
	if len(data) == 0 {
		return ErrStreamAuth
	}
	s.jobs = s.jobs[:0]
	for off := 0; off < len(data); off += s.full {
		end := min(off+s.full, len(data))
		piece := data[off:end]
		if len(piece) < 4+secureChunkOverhd {
			return ErrStreamAuth
		}
		last := eof && end == len(data)
		ax, as := s.rat.forChunk(s.idx)
		s.jobs = append(s.jobs, secJob{ax: ax, as: as, i: s.idx, last: last, in: piece, open: true,
			inner: make([]byte, 0, len(piece)-16), out: make([]byte, len(piece))})
		s.idx++
		if last {
			s.done = true
		}
	}
	runSecJobs(s.jobs, s.adx, s.ads, s.workers)
	s.rat.retire()
	defer func() {
		for k := range s.jobs {
			s.jobs[k].ax, s.jobs[k].as = nil, nil
		}
	}()
	s.outBuf = s.outBuf[:0]
	for k := range s.jobs {
		j := &s.jobs[k]
		if !j.ok {
			s.done = false
			return ErrStreamAuth
		}
		f := j.out
		dl := int(binary.LittleEndian.Uint32(f))
		// framing kanonik: panjang masuk akal, padding nol, tidak ada data setelah potongan pendek/berpadding
		if dl > len(f)-4 || (s.seenShort && dl != 0) {
			s.done = false
			return ErrStreamAuth
		}
		for _, b := range f[4+dl:] {
			if b != 0 {
				s.done = false
				return ErrStreamAuth
			}
		}
		if dl < len(f)-4 || len(f) < s.c {
			s.seenShort = true
		}
		s.outBuf = append(s.outBuf, f[4:4+dl]...)
	}
	if s.done {
		s.rat.wipe()
	}
	return nil
}

func (s *SecureReader) Read(p []byte) (int, error) {
	for s.pos == len(s.outBuf) {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		s.pos = 0
		if err := s.nextBatch(); err != nil {
			s.err = err
			s.rat.wipe()
			s.outBuf = s.outBuf[:0]
			return 0, err
		}
	}
	c := copy(p, s.outBuf[s.pos:])
	s.pos += c
	return c, nil
}

// ---------------------------------------------------------------- password

// NewSecurePasswordWriter mengenkripsi XUE2 dengan password: master = HKDF-SHA-512(XUE-PWKDF-id || PBKDF2-SHA-512).
// p nol = DefaultPasswordParams. Untuk file siluman, penerima harus memakai parameter p yang sama.
func NewSecurePasswordWriter(w io.Writer, password []byte, p PasswordParams, opts *SecureOptions) (*SecureWriter, error) {
	if p == (PasswordParams{}) {
		p = DefaultPasswordParams
	}
	if !p.valid() {
		return nil, errPWParams
	}
	salt, err := secureSalt(opts)
	if err != nil {
		return nil, err
	}
	master := securePasswordMaster(password, salt, p)
	defer wipeBytes(master)
	return newSecureWriter(w, master, salt, p, opts, nil)
}

// NewSecurePasswordReader membuka XUE2 berpassword. File biasa: parameter dibaca dari header dan ditolak bila
// memorinya melebihi 2^maxMemLog2 blok (<= 0 = DefaultMaxPasswordMemLog2). File siluman: tidak ada yang terlihat,
// jadi p harus sama dengan saat enkripsi (nol = DefaultPasswordParams).
func NewSecurePasswordReader(r io.Reader, password []byte, p PasswordParams, maxMemLog2 int, opts *SecureOptions) (*SecureReader, error) {
	if maxMemLog2 <= 0 {
		maxMemLog2 = DefaultMaxPasswordMemLog2
	}
	if p == (PasswordParams{}) {
		p = DefaultPasswordParams
	}
	br := bufioOf(r)
	prefix, err := readSecurePrefix(br)
	if err != nil {
		return nil, err
	}
	stealth := opts != nil && opts.Stealth
	masterFor := func(salt, h12 []byte) ([]byte, error) {
		q := p
		if h12 != nil {
			q = PasswordParams{MemLog2: int(h12[8]), Passes: int(h12[9])}
		}
		if !q.valid() {
			return nil, errPWParams
		}
		if q.costTooHigh(maxMemLog2) {
			return nil, ErrPasswordCost
		}
		return securePasswordMaster(password, salt, q), nil
	}
	sr, err := openSecure(br, prefix, stealth, masterFor, true, opts, nil)
	if errors.Is(err, errSecureHeader) && stealth {
		return nil, ErrWrongPassword // siluman: password salah membuat header acak
	}
	return sr, err
}
