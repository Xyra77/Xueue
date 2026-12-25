package main

// xueue doctor: memeriksa hal di luar kode yang menentukan apakah kunci bisa bocor dari memori ke disk atau ke
// proses lain (swap, hibernasi, enkripsi disk, core dump, ptrace, batas mlock) dan apakah biner ini dibangun
// dengan penghapusan memori runtime/secret. Hanya membaca, tidak mengubah apa pun.

import (
	"fmt"
	"runtime"

	"github.com/Xyra77/Xueue"
)

type finding struct {
	level string // OK, PERINGATAN, INFO
	what  string
	fix   string
}

func cmdDoctor() {
	fmt.Printf("xueue doctor (%s/%s)\n\n", runtime.GOOS, runtime.GOARCH)
	var fs []finding
	if xueue.SecretErasure {
		fs = append(fs, finding{"OK", "biner dibangun dengan runtime/secret: register, stack, dan heap kripto dihapus", ""})
	} else if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		fs = append(fs, finding{"PERINGATAN", "biner dibangun TANPA runtime/secret: sisa kunci dari pustaka standar (AES, HMAC) bisa tertinggal di memori",
			"bangun ulang: GOEXPERIMENT=runtimesecret go build -o xueue ./cmd/xueue  (atau: make build-secret)"})
	} else {
		fs = append(fs, finding{"INFO", "runtime/secret hanya penuh di linux/amd64 dan linux/arm64", ""})
	}
	if avail, locked := xueue.LockedMemoryStatus(); avail && locked {
		fs = append(fs, finding{"OK", "arena kunci rantai terkunci di RAM (tidak pernah masuk swap, tidak ikut core dump)", ""})
	} else if avail {
		fs = append(fs, finding{"PERINGATAN", "arena kunci tersedia tapi gagal di-mlock", "naikkan batas: ulimit -l 1024 (atau lebih)"})
	} else {
		fs = append(fs, finding{"INFO", "arena kunci terkunci tidak tersedia di sistem ini; kunci rantai memakai heap biasa", ""})
	}
	fs = append(fs, platformChecks()...)
	warn := 0
	for _, f := range fs {
		fmt.Printf("[%-10s] %s\n", f.level, f.what)
		if f.fix != "" {
			fmt.Printf("             saran: %s\n", f.fix)
		}
		if f.level == "PERINGATAN" {
			warn++
		}
	}
	fmt.Printf("\n%d peringatan. Catatan: doctor tidak bisa melihat semuanya (mis. snapshot VM, backup memori, malware root).\n", warn)
}
