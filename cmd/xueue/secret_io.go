package main

// Penanganan berkas rahasia dan plaintext di CLI (audit putaran 3: celah I, J, M).

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// readSecret membaca kunci rahasia, file password, dsb., dan memperingatkan bila user lain bisa membacanya.
func readSecret(path string) []byte {
	warnPerms(path)
	return readAll(path)
}

// warnPerms: peringatan (bukan penolakan) bila berkas rahasia terbaca grup atau user lain, seperti ssh.
func warnPerms(path string) {
	if runtime.GOOS == "windows" || path == "-" {
		return
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	if m := st.Mode().Perm(); m&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "xueue: PERINGATAN: izin %s adalah %04o, berkas rahasia ini bisa dibaca user lain; jalankan: chmod 600 %s\n",
			path, m, path)
	}
}

// plainBufLimit: plaintext sampai sebesar ini ditahan di memori sampai seluruh file terautentikasi (flag -buffer).
var plainBufLimit = 64 << 20

// withPlainOutput menulis plaintext hasil dekripsi. Plaintext ditahan di memori sampai fn selesai tanpa galat, yaitu
// sampai SELURUH file terautentikasi, baru ditulis ke tujuan. Dulu setiap potongan langsung ditulis ke berkas
// sementara, sehingga file yang terpotong atau diubah di ekor tetap meninggalkan plaintext di disk (celah J).
// Bila plaintext melebihi plainBufLimit, sisanya ditumpahkan ke berkas sementara seperti dulu (dengan peringatan);
// bila kemudian gagal, berkas itu ditimpa nol sebelum dihapus (upaya terbaik: SSD dan sistem berkas copy-on-write
// bisa menyimpan salinan lama).
func withPlainOutput(path string, fn func(io.Writer) error) error {
	sw := &spillWriter{limit: plainBufLimit, path: path}
	if err := fn(sw); err != nil {
		sw.abort()
		return err
	}
	return sw.commit()
}

type spillWriter struct {
	limit   int
	path    string
	buf     bytes.Buffer
	f       *os.File // berkas sementara setelah tumpah (atau nil)
	n       int64
	stdout  bool // tumpah langsung ke stdout
	spilled bool
}

func (s *spillWriter) Write(p []byte) (int, error) {
	if !s.spilled && s.buf.Len()+len(p) <= s.limit {
		return s.buf.Write(p)
	}
	if !s.spilled {
		if err := s.spill(); err != nil {
			return 0, err
		}
	}
	var n int
	var err error
	if s.stdout {
		n, err = os.Stdout.Write(p)
	} else {
		n, err = s.f.Write(p)
		s.n += int64(n)
	}
	return n, err
}

func (s *spillWriter) spill() error {
	s.spilled = true
	fmt.Fprintf(os.Stderr, "xueue: PERINGATAN: plaintext melebihi -buffer %d MiB; sisanya ditulis sebelum seluruh file terautentikasi\n", s.limit>>20)
	if s.path == "-" {
		s.stdout = true
		_, err := os.Stdout.Write(s.buf.Bytes())
		s.wipeBuf()
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), "."+filepath.Base(s.path)+".tmp*")
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	s.f = f
	n, err := f.Write(s.buf.Bytes())
	s.n = int64(n)
	s.wipeBuf()
	return err
}

func (s *spillWriter) wipeBuf() {
	b := s.buf.Bytes()
	clear(b[:cap(b)])
	s.buf.Reset()
}

func (s *spillWriter) abort() {
	s.wipeBuf()
	if s.f != nil {
		name := s.f.Name()
		if _, err := s.f.Seek(0, io.SeekStart); err == nil {
			zero := make([]byte, 1<<16)
			for left := s.n; left > 0; {
				k := min(left, int64(len(zero)))
				if _, err := s.f.Write(zero[:k]); err != nil {
					break
				}
				left -= k
			}
			s.f.Sync()
		}
		s.f.Close()
		os.Remove(name)
	}
}

func (s *spillWriter) commit() error {
	if s.stdout {
		return nil
	}
	if s.f == nil {
		defer s.wipeBuf()
		return withOutput(s.path, 0o600, func(w io.Writer) error {
			_, err := w.Write(s.buf.Bytes())
			return err
		})
	}
	name := s.f.Name()
	if err := s.f.Sync(); err != nil {
		s.abort()
		return err
	}
	if err := s.f.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, s.path)
}
