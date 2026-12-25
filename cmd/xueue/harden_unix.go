//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package main

import "syscall"

// harden: di Unix selain Linux hanya core dump yang dimatikan (RLIMIT_CORE=0). RAM tidak dikunci.
func harden(verbose bool) {
	syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}
