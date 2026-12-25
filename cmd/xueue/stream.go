package main

// Penulisan keluaran yang aman (file sementara, fsync, rename, fsync direktori) dan pembuka masukan.

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// withOutput menjalankan fn dengan penulis ke path. Untuk file: tulis ke file sementara di
// direktori yang sama, fsync, lalu rename HANYA bila fn sukses; bila gagal file sementara dihapus,
// jadi tujuan tidak pernah berisi data setengah jadi atau belum terverifikasi.
func withOutput(path string, perm os.FileMode, fn func(io.Writer) error) error {
	if path == "-" {
		w := bufio.NewWriterSize(os.Stdout, 1<<16)
		if err := fn(w); err != nil {
			w.Flush()
			return err
		}
		return w.Flush()
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<16)
	if err := fn(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(filepath.Dir(path))
}

// syncDir memastikan entri direktori (hasil rename) tersimpan di disk. Windows tidak mendukung
// fsync direktori dan NTFS mencatat rename di jurnalnya, jadi dilewati di sana.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func openInput(path string) (io.ReadCloser, error) {
	if path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(path)
}
