//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
)

// harden: kebersihan memori untuk mode paranoid (Linux).
//   - PR_SET_DUMPABLE=0: tidak ada core dump, dan proses lain milik user yang sama tidak bisa membaca memori
//     proses ini lewat ptrace atau /proc/<pid>/mem (root tetap bisa).
//   - RLIMIT_CORE=0: cadangan bila dumpable diaktifkan lagi.
//   - mlockall: memori tidak di-swap ke disk, HANYA bila RLIMIT_MEMLOCK cukup besar (>= 1 GiB atau tak terbatas).
//     Dengan batas kecil, MCL_FUTURE bisa membuat alokasi berikutnya gagal dan program crash, jadi dilewati.
func harden(verbose bool) {
	const prSetDumpable = 4
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 && verbose {
		fmt.Fprintln(os.Stderr, "xueue: peringatan: gagal mematikan dump proses:", e)
	}
	syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
	var lim syscall.Rlimit
	const rlimitMemlock = 8
	if err := syscall.Getrlimit(rlimitMemlock, &lim); err != nil || (lim.Cur != ^uint64(0) && lim.Cur < 1<<30) {
		if verbose {
			fmt.Fprintln(os.Stderr, "xueue: peringatan: RAM tidak dikunci (ulimit -l terlalu kecil); kunci bisa ikut masuk swap."+
				" Naikkan dengan 'ulimit -l unlimited' bila diizinkan, atau pakai swap terenkripsi.")
		}
		return
	}
	if err := syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE); err != nil && verbose {
		fmt.Fprintln(os.Stderr, "xueue: peringatan: gagal mengunci RAM:", err)
	}
}
