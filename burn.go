package xueue

import "sync/atomic"

// burnStack menimpa area stack di bawah frame pemanggil dengan nol. Fungsi kripto yang sudah selesai
// meninggalkan salinan kunci di frame stack yang sudah mati (variabel sementara, register yang di-spill);
// wipe pada heap tidak menjangkaunya. Memanggil fungsi dengan frame besar yang diisi nol menimpa area itu
// (teknik "burn stack" seperti di libgcrypt). Hanya menjangkau stack goroutine yang sedang berjalan.
// Pada build GOEXPERIMENT=runtimesecret, runtime/secret.Do melakukan ini (dan lebih) secara resmi.
//
//go:noinline
func burnStack() {
	var buf [8 << 10]byte // muat di stack yang sudah disiapkan prepareStack (tidak memicu pemindahan stack)
	burnSink(buf[:])
}

//go:noinline
func burnSink(b []byte) {
	for i := range b {
		b[i] = 0
	}
	burnSeen.Store(uint32(b[len(b)-1])) // atomik: dipanggil dari banyak goroutine; mencegah kompiler membuang penulisan
}

var burnSeen atomic.Uint32

// prepareStack memaksa stack goroutine tumbuh SEBELUM ada kunci di stack. Goroutine mulai dengan stack kecil;
// bila stack tumbuh di tengah operasi kripto, runtime menyalinnya ke tempat baru dan melepas stack lama tanpa
// dinolkan, lengkap dengan kunci mentah di frame yang sedang aktif (terukur lewat TestMemScan). Dipanggil di
// awal setiap goroutine worker.
//
//go:noinline
func prepareStack() {
	var buf [24 << 10]byte
	burnSink(buf[:])
}
