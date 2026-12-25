package nol

// Enkripsi streaming NOL2 dengan konstruksi STREAM (Hoang, Reyhanitabar, Rogaway, Vizar 2015),
// memori tetap berapa pun ukuran data. Format (sama persis dengan yang dipakai CLI):
//
//	header (16 byte) = "NOL2" | log2(ukuran potongan) | prefix nonce acak 11 byte
//	potongan ke-i    = NOL-AE.Seal(nonce_i, plaintext potongan, AD) ; panjang <= potongan + 32
//	nonce_i          = prefix(11) | i (uint32 big-endian) | 1 bila potongan terakhir, 0 bila bukan
//	AD               = header | associated data dari pengguna
//
// Nomor urut mencegah tukar/ulang potongan, flag terakhir mencegah pemotongan dan penambahan,
// header ikut diautentikasi. Data kosong tetap punya satu potongan (kosong, terakhir).

import (
	"bufio"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

const (
	StreamHeaderSize = 16
	streamLog2Chunk  = 16 // 64 KiB
	streamPrefixLen  = 11
)

var streamMagic = []byte("NOL2")

// ErrStreamAuth: potongan gagal diverifikasi, atau stream terpotong / ditambah / disusun ulang.
var ErrStreamAuth = errors.New("nol: autentikasi stream gagal (key, AD, atau data salah / rusak / terpotong)")

func streamNonce(prefix []byte, i uint32, last bool) []byte {
	n := make([]byte, NonceSize)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[streamPrefixLen:], i)
	if last {
		n[15] = 1
	}
	return n
}

// StreamWriter mengenkripsi semua yang ditulis ke dalamnya. Close WAJIB dipanggil: Close menulis
// potongan terakhir. Tanpa Close, pembaca akan menolak stream sebagai terpotong.
type StreamWriter struct {
	w      io.Writer
	a      cipher.AEAD
	ad     []byte
	prefix []byte
	buf    []byte // plaintext tertunda, paling banyak satu potongan
	ct     []byte
	i      uint32
	err    error
	closed bool
}

// NewStreamWriter membuat penulis NOL2 ke w dengan key 32 byte dan associated data ad.
// Header (dengan prefix nonce acak dari crypto/rand) langsung ditulis.
func NewStreamWriter(w io.Writer, key, ad []byte) (*StreamWriter, error) {
	a, err := NewAEAD(key)
	if err != nil {
		return nil, err
	}
	header := make([]byte, StreamHeaderSize)
	copy(header, streamMagic)
	header[4] = streamLog2Chunk
	if _, err := rand.Read(header[5:]); err != nil {
		return nil, err
	}
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	chunk := 1 << streamLog2Chunk
	return &StreamWriter{
		w: w, a: a, prefix: header[5:],
		ad:  append(append([]byte(nil), header...), ad...),
		buf: make([]byte, 0, chunk),
		ct:  make([]byte, 0, chunk+TagSize),
	}, nil
}

func (s *StreamWriter) flush(last bool) error {
	s.ct = s.a.Seal(s.ct[:0], streamNonce(s.prefix, s.i, last), s.buf, s.ad)
	if _, err := s.w.Write(s.ct); err != nil {
		return err
	}
	s.buf = s.buf[:0]
	if !last {
		if s.i == ^uint32(0) {
			return errors.New("nol: stream terlalu panjang")
		}
		s.i++
	}
	return nil
}

// Write mengenkripsi p. Potongan penuh baru dikirim ketika ada data sesudahnya, supaya potongan
// penuh terakhir bisa ditandai "terakhir" oleh Close.
func (s *StreamWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("nol: Write setelah Close")
	}
	if s.err != nil {
		return 0, s.err
	}
	n := len(p)
	for len(p) > 0 {
		if len(s.buf) == cap(s.buf) {
			if s.err = s.flush(false); s.err != nil {
				return n - len(p), s.err
			}
		}
		c := min(len(p), cap(s.buf)-len(s.buf))
		s.buf = append(s.buf, p[:c]...)
		p = p[c:]
	}
	return n, nil
}

// Close menulis potongan terakhir. Tidak menutup penulis di bawahnya.
func (s *StreamWriter) Close() error {
	if s.closed {
		return s.err
	}
	s.closed = true
	if s.err != nil {
		return s.err
	}
	s.err = s.flush(true)
	return s.err
}

// StreamReader mendekripsi stream NOL2. Read hanya melepas plaintext dari potongan yang sudah
// lolos verifikasi. Pemotongan baru ketahuan di akhir (Read mengembalikan ErrStreamAuth, bukan
// io.EOF), jadi semua data yang sudah dibaca harus dibuang bila Read pernah gagal.
type StreamReader struct {
	r      *bufio.Reader
	a      cipher.AEAD
	ad     []byte
	prefix []byte
	buf    []byte
	pt     []byte
	pos    int
	i      uint32
	done   bool
	err    error
}

// NewStreamReader membaca header NOL2 dari r dan menyiapkan dekripsi.
func NewStreamReader(r io.Reader, key, ad []byte) (*StreamReader, error) {
	a, err := NewAEAD(key)
	if err != nil {
		return nil, err
	}
	br, ok := r.(*bufio.Reader)
	if !ok || br.Size() < 1<<17 {
		br = bufio.NewReaderSize(r, 1<<17)
	}
	header := make([]byte, StreamHeaderSize)
	if _, err := io.ReadFull(br, header); err != nil || string(header[:4]) != string(streamMagic) {
		return nil, errors.New("nol: bukan stream NOL2")
	}
	if header[4] < 10 || header[4] > 24 {
		return nil, errors.New("nol: ukuran potongan di header tidak didukung")
	}
	return &StreamReader{
		r: br, a: a, prefix: header[5:],
		ad:  append(append([]byte(nil), header...), ad...),
		buf: make([]byte, 1<<header[4]+TagSize),
	}, nil
}

// readChunk mengisi buf penuh bila bisa dan melaporkan apakah tidak ada byte lagi sesudahnya.
func (s *StreamReader) readChunk() (int, bool, error) {
	n, err := io.ReadFull(s.r, s.buf)
	switch err {
	case nil:
		if _, perr := s.r.Peek(1); perr == io.EOF {
			return n, true, nil
		} else if perr != nil {
			return n, false, perr
		}
		return n, false, nil
	case io.EOF, io.ErrUnexpectedEOF:
		return n, true, nil
	default:
		return n, false, err
	}
}

func (s *StreamReader) next() error {
	n, last, err := s.readChunk()
	if err != nil {
		return err
	}
	if n < TagSize {
		return ErrStreamAuth
	}
	s.pt, err = s.a.Open(s.pt[:0], streamNonce(s.prefix, s.i, last), s.buf[:n], s.ad)
	if err != nil {
		return ErrStreamAuth
	}
	s.pos = 0
	if last {
		s.done = true
	} else {
		if s.i == ^uint32(0) {
			return ErrStreamAuth
		}
		s.i++
	}
	return nil
}

func (s *StreamReader) Read(p []byte) (int, error) {
	for s.pos == len(s.pt) {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		if s.err = s.next(); s.err != nil {
			s.pt, s.pos = nil, 0
			return 0, s.err
		}
	}
	c := copy(p, s.pt[s.pos:])
	s.pos += c
	return c, nil
}
