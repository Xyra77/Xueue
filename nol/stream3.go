package nol

// NOL3: format stream generasi ketiga. Dibanding NOL2:
//
//   - Kunci per file: K0 = MAC(master, "NOL3/kdf" || header[0:32]) dengan salt acak 24 byte di header,
//     jadi tiap file memakai kunci turunan sendiri dan nonce cukup berupa nomor potongan.
//   - Key commitment: header memuat MAC(K0, "NOL3/commit"). Key salah langsung ketahuan sebelum data
//     apa pun diproses, dan satu ciphertext tidak bisa dibuat sah untuk dua key berbeda.
//   - Pivot (rotasi kunci satu arah): tiap `interval` potongan, kunci rantai berpindah
//     K_{e+1} = MAC(K_e, "NOL3/pivot") dan kunci lama dihapus dari memori. Kunci enkripsi epoch e =
//     MAC(K_e, "NOL3/enc"). Bocornya kunci di epoch e tidak membuka epoch sebelumnya.
//     Level 1..5: makin tinggi makin sering pivot dan makin banyak ronde (lihat Levels).
//   - AD banyak bagian: AD diberikan sebagai daftar bagian, dikodekan JoinAD (tidak ambigu, jadi
//     ["ab","c"] dan ["a","bc"] berbeda), lalu di-hash bersama header: adDigest = NOL-H-256(header || JoinAD).
//     Biaya per potongan tetap berapa pun besar dan banyaknya AD.
//   - Potongan dienkripsi NOL-AE2 (rate 32) dan dikerjakan paralel di beberapa goroutine.
//     Hasilnya identik berapa pun jumlah worker.
//
// Tata letak:
//
//	header (64) = "NOL3" | versi 1 | level | log2 potongan | 0 | salt (24) | commit (32)
//	potongan i  = NOL-AE2(enc_e, nonce_i, adDigest, plaintext_i), e = i / interval
//	nonce_i     = i (uint64 big-endian) | 1 bila terakhir, 0 bila bukan | 7 byte nol

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
)

const (
	Stream3HeaderSize = 64
	stream3Version    = 1
	defaultLog2Chunk3 = 16
)

var stream3Magic = []byte("NOL3")

// Level: parameter keamanan NOL3. Makin tinggi makin ketat (dan sedikit lebih lambat).
type Level struct {
	PivotEvery int // pivot kunci setiap berapa potongan
	Rounds     int // ronde NOL-AE2
}

// Levels: level 1..5. Level default 3.
var Levels = map[int]Level{
	1: {1024, 24}, // pivot tiap 64 MiB (potongan 64 KiB)
	2: {256, 24},  // tiap 16 MiB
	3: {64, 24},   // tiap 4 MiB
	4: {16, 28},   // tiap 1 MiB, ronde 28
	5: {1, 32},    // tiap potongan, ronde 32
}

// DefaultLevel: level NOL3 bila tidak disebut.
const DefaultLevel = 3

var (
	// ErrWrongKey: key commitment di header tidak cocok (key salah, atau header diubah).
	ErrWrongKey = errors.New("nol: key salah atau header diubah (key commitment tidak cocok)")
	// ErrLevelTooLow: file memakai level di bawah MinLevel yang diminta pembaca.
	ErrLevelTooLow = errors.New("nol: level keamanan file di bawah minimum yang diminta")
)

// JoinAD mengodekan AD banyak bagian secara tidak ambigu:
// uvarint(jumlah bagian) || untuk tiap bagian: uvarint(panjang) || bagian.
func JoinAD(parts ...[]byte) []byte {
	n := binary.MaxVarintLen64
	for _, p := range parts {
		n += binary.MaxVarintLen64 + len(p)
	}
	out := make([]byte, 0, n)
	out = binary.AppendUvarint(out, uint64(len(parts)))
	for _, p := range parts {
		out = binary.AppendUvarint(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}

// StreamOptions mengatur NOL3. Nilai nol berarti default.
type StreamOptions struct {
	Level     int      // 1..5 (penulis); default DefaultLevel
	MinLevel  int      // pembaca menolak file dengan level di bawah ini (default 1)
	AD        [][]byte // associated data banyak bagian; harus sama persis saat dekripsi
	Workers   int      // jumlah goroutine; default runtime.GOMAXPROCS(0)
	Log2Chunk int      // ukuran potongan 2^n byte, 10..24; default 16 (64 KiB)
	Rand      io.Reader
}

func (o *StreamOptions) workers() int {
	if o != nil && o.Workers > 0 {
		return o.Workers
	}
	return runtime.GOMAXPROCS(0)
}

func kdf(key []byte, label string, data []byte) [32]byte {
	m, _ := NewMAC(key, 32)
	m.Write([]byte(label))
	m.Write(data)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func wipe32(b *[32]byte) { *b = [32]byte{} }

// keyRatchet menghasilkan kunci enkripsi per potongan secara berurutan, dengan pivot tiap interval.
type keyRatchet struct {
	chain    [32]byte
	enc      *aead2
	interval uint64
	rounds   int
	next     uint64   // potongan berikutnya yang kuncinya akan diminta
	retired  []*aead2 // kunci epoch lama yang masih dipakai batch berjalan; dihapus oleh retire
}

func (k *keyRatchet) forChunk(i uint64) *aead2 {
	if i != k.next {
		panic("nol: ratchet harus maju berurutan")
	}
	k.next++
	if i%k.interval == 0 {
		if i > 0 {
			nc := kdf(k.chain[:], "NOL3/pivot", nil)
			wipe32(&k.chain) // kunci rantai lama dihapus: epoch sebelumnya tidak bisa diturunkan lagi
			k.chain = nc
			if k.enc != nil {
				// jangan dihapus sekarang: potongan sebelumnya di batch yang sama belum dikerjakan
				k.retired = append(k.retired, k.enc)
			}
		}
		e := kdf(k.chain[:], "NOL3/enc", nil)
		k.enc = newAEAD2(e[:], k.rounds)
		wipe32(&e)
	}
	return k.enc
}

// retire menghapus kunci epoch lama setelah batch yang memakainya selesai.
func (k *keyRatchet) retire() {
	for i, a := range k.retired {
		a.k = [4]uint64{}
		k.retired[i] = nil
	}
	k.retired = k.retired[:0]
}

func (k *keyRatchet) wipe() {
	k.retire()
	wipe32(&k.chain)
	if k.enc != nil {
		k.enc.k = [4]uint64{}
	}
}

func nonce3(i uint64, last bool) [NonceSize]byte {
	var n [NonceSize]byte
	binary.BigEndian.PutUint64(n[:], i)
	if last {
		n[8] = 1
	}
	return n
}

// setup3 menurunkan K0, commitment, dan adDigest dari 32 byte pertama header.
func setup3(master []byte, h32 []byte, ad [][]byte) (k0, commit [32]byte, adDig [32]byte) {
	k0 = kdf(master, "NOL3/kdf", h32)
	commit = kdf(k0[:], "NOL3/commit", nil)
	d := newDigest(32, Rounds)
	d.Write(h32)
	d.Write(commit[:])
	d.Write(JoinAD(ad...))
	d.sumInto(adDig[:])
	return
}

type job3 struct {
	a    *aead2
	n    [NonceSize]byte
	in   []byte
	out  []byte
	ok   bool
	open bool
}

// runJobs mengerjakan jobs di paling banyak w goroutine.
func runJobs(jobs []job3, ad []byte, w int) {
	if w > len(jobs) {
		w = len(jobs)
	}
	do := func(j *job3) {
		if j.open {
			c := j.in[:len(j.in)-TagSize]
			j.ok = j.a.openInto(j.out, j.n[:], c, j.in[len(c):], ad)
		} else {
			j.a.sealInto(j.out, j.n[:], j.in, ad)
		}
	}
	if w <= 1 {
		for i := range jobs {
			do(&jobs[i])
		}
		return
	}
	var wg sync.WaitGroup
	for g := 0; g < w; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < len(jobs); i += w {
				do(&jobs[i])
			}
		}(g)
	}
	wg.Wait()
}

// StreamWriter3 mengenkripsi ke format NOL3. Close WAJIB dipanggil (menulis potongan terakhir).
type StreamWriter3 struct {
	w       io.Writer
	r       keyRatchet
	ad      [32]byte
	chunk   int
	batch   int // potongan per batch paralel
	workers int
	buf     []byte // plaintext tertunda
	out     []byte
	jobs    []job3
	idx     uint64
	err     error
	closed  bool
}

// NewStreamWriter3 membuat penulis NOL3 ke w dengan master key 32 byte. Header langsung ditulis.
func NewStreamWriter3(w io.Writer, key []byte, opts *StreamOptions) (*StreamWriter3, error) {
	if len(key) != KeySize {
		return nil, errors.New("nol: key harus 32 byte")
	}
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	if o.Level == 0 {
		o.Level = DefaultLevel
	}
	lv, ok := Levels[o.Level]
	if !ok {
		return nil, errors.New("nol: level harus 1..5")
	}
	if o.Log2Chunk == 0 {
		o.Log2Chunk = defaultLog2Chunk3
	}
	if o.Log2Chunk < 10 || o.Log2Chunk > 24 {
		return nil, errors.New("nol: Log2Chunk harus 10..24")
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	header := make([]byte, Stream3HeaderSize)
	copy(header, stream3Magic)
	header[4], header[5], header[6] = stream3Version, byte(o.Level), byte(o.Log2Chunk)
	if _, err := io.ReadFull(o.Rand, header[8:32]); err != nil {
		return nil, err
	}
	k0, commit, adDig := setup3(key, header[:32], o.AD)
	copy(header[32:], commit[:])
	if _, err := w.Write(header); err != nil {
		wipe32(&k0)
		return nil, err
	}
	workers := o.workers()
	batch := 2 * workers
	if batch < 1 {
		batch = 1
	}
	chunk := 1 << o.Log2Chunk
	s := &StreamWriter3{
		w: w, ad: adDig, chunk: chunk, batch: batch, workers: workers,
		r:    keyRatchet{chain: k0, interval: uint64(lv.PivotEvery), rounds: lv.Rounds},
		buf:  make([]byte, 0, batch*chunk+1),
		out:  make([]byte, batch*(chunk+TagSize)),
		jobs: make([]job3, 0, batch),
	}
	wipe32(&k0)
	return s, nil
}

// encrypt mengenkripsi data (kelipatan potongan, kecuali saat final) lalu menulisnya.
func (s *StreamWriter3) encrypt(data []byte, final bool) error {
	n := (len(data) + s.chunk - 1) / s.chunk
	if n == 0 { // hanya terjadi saat final dengan data kosong
		n = 1
	}
	s.jobs = s.jobs[:0]
	off, oo := 0, 0
	for c := 0; c < n; c++ {
		end := off + s.chunk
		if end > len(data) {
			end = len(data)
		}
		last := final && c == n-1
		j := job3{a: s.r.forChunk(s.idx), n: nonce3(s.idx, last), in: data[off:end]}
		j.out = s.out[oo : oo+(end-off)+TagSize]
		s.jobs = append(s.jobs, j)
		oo += end - off + TagSize
		off = end
		s.idx++
	}
	runJobs(s.jobs, s.ad[:], s.workers)
	s.r.retire()
	_, err := s.w.Write(s.out[:oo])
	return err
}

// Write mengenkripsi p. Potongan dikirim per batch, dan hanya bila masih ada data sesudahnya,
// supaya potongan penuh terakhir bisa ditandai "terakhir" oleh Close.
func (s *StreamWriter3) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("nol: Write setelah Close")
	}
	if s.err != nil {
		return 0, s.err
	}
	full := s.batch * s.chunk
	n := len(p)
	for len(p) > 0 {
		c := full + 1 - len(s.buf)
		if c > len(p) {
			c = len(p)
		}
		s.buf = append(s.buf, p[:c]...)
		p = p[c:]
		if len(s.buf) > full {
			if s.err = s.encrypt(s.buf[:full], false); s.err != nil {
				return n - len(p), s.err
			}
			s.buf = append(s.buf[:0], s.buf[full:]...)
		}
	}
	return n, nil
}

// Close mengenkripsi sisa data sebagai potongan terakhir dan menghapus kunci dari memori.
// Tidak menutup penulis di bawahnya.
func (s *StreamWriter3) Close() error {
	if s.closed {
		return s.err
	}
	s.closed = true
	defer s.r.wipe()
	if s.err != nil {
		return s.err
	}
	s.err = s.encrypt(s.buf, true)
	return s.err
}

// StreamReader3 mendekripsi NOL3. Read hanya melepas plaintext dari potongan yang sudah lolos
// verifikasi. Pemotongan baru ketahuan di akhir (Read mengembalikan ErrStreamAuth, bukan io.EOF),
// jadi semua data yang sudah dibaca harus dibuang bila Read pernah gagal.
type StreamReader3 struct {
	r       *bufio.Reader
	rat     keyRatchet
	ad      [32]byte
	full    int
	batch   int
	workers int
	in      []byte
	pt      []byte
	pos     int
	idx     uint64
	level   int
	done    bool
	err     error
	jobs    []job3
}

// NewStreamReader3 membaca dan memeriksa header NOL3 (termasuk key commitment).
func NewStreamReader3(r io.Reader, key []byte, opts *StreamOptions) (*StreamReader3, error) {
	if len(key) != KeySize {
		return nil, errors.New("nol: key harus 32 byte")
	}
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	br, ok := r.(*bufio.Reader)
	if !ok || br.Size() < 1<<17 {
		br = bufio.NewReaderSize(r, 1<<17)
	}
	header := make([]byte, Stream3HeaderSize)
	if _, err := io.ReadFull(br, header); err != nil || string(header[:4]) != string(stream3Magic) {
		return nil, errors.New("nol: bukan stream NOL3")
	}
	lv, ok := Levels[int(header[5])]
	if header[4] != stream3Version || !ok || header[6] < 10 || header[6] > 24 || header[7] != 0 {
		return nil, errors.New("nol: header NOL3 tidak didukung")
	}
	k0, commit, adDig := setup3(key, header[:32], o.AD)
	if subtle.ConstantTimeCompare(commit[:], header[32:]) != 1 {
		wipe32(&k0)
		return nil, ErrWrongKey
	}
	if int(header[5]) < o.MinLevel {
		wipe32(&k0)
		return nil, ErrLevelTooLow
	}
	workers := o.workers()
	batch := 2 * workers
	full := 1<<header[6] + TagSize
	s := &StreamReader3{
		r: br, ad: adDig, full: full, batch: batch, workers: workers, level: int(header[5]),
		rat:  keyRatchet{chain: k0, interval: uint64(lv.PivotEvery), rounds: lv.Rounds},
		in:   make([]byte, batch*full),
		pt:   make([]byte, 0, batch*full),
		jobs: make([]job3, 0, batch),
	}
	wipe32(&k0)
	return s, nil
}

// Level mengembalikan level keamanan file yang sedang dibaca.
func (s *StreamReader3) Level() int { return s.level }

func (s *StreamReader3) nextBatch() error {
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
		return ErrStreamAuth // potongan terakhir hilang
	}
	s.jobs = s.jobs[:0]
	s.pt = s.pt[:0]
	for off := 0; off < len(data); off += s.full {
		end := off + s.full
		if end > len(data) {
			end = len(data)
		}
		piece := data[off:end]
		if len(piece) < TagSize {
			return ErrStreamAuth
		}
		last := eof && end == len(data)
		j := job3{a: s.rat.forChunk(s.idx), n: nonce3(s.idx, last), in: piece, open: true}
		start := len(s.pt)
		s.pt = s.pt[:start+len(piece)-TagSize]
		j.out = s.pt[start:]
		s.jobs = append(s.jobs, j)
		s.idx++
		if last {
			s.done = true
		}
	}
	runJobs(s.jobs, s.ad[:], s.workers)
	s.rat.retire()
	// lepas hanya awalan potongan yang lolos; potongan pertama yang gagal menghentikan stream
	good := 0
	for _, j := range s.jobs {
		if !j.ok {
			s.pt = s.pt[:good]
			s.done = false
			return ErrStreamAuth
		}
		good += len(j.out)
	}
	if s.done {
		s.rat.wipe()
	}
	return nil
}

func (s *StreamReader3) Read(p []byte) (int, error) {
	for s.pos == len(s.pt) {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		s.pos = 0
		s.pt = s.pt[:0]
		if err := s.nextBatch(); err != nil {
			s.err = err
			s.rat.wipe()
			if s.pos < len(s.pt) { // masih ada awalan yang lolos: lepas dulu, galat menyusul
				break
			}
			return 0, err
		}
	}
	c := copy(p, s.pt[s.pos:])
	s.pos += c
	return c, nil
}
