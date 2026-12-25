//go:build linux

package xueue

import "syscall"

const (
	madvDontDump   = 16 // MADV_DONTDUMP
	madvWipeOnFork = 18 // MADV_WIPEONFORK (Linux 4.14+)
)

func platformLockedAlloc(n int) ([]byte, bool) {
	mem, err := syscall.Mmap(-1, 0, n, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, false
	}
	syscall.Madvise(mem, madvDontDump)
	syscall.Madvise(mem, madvWipeOnFork)
	return mem, syscall.Mlock(mem) == nil
}
