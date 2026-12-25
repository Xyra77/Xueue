//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package main

import (
	"fmt"
	"os"
)

// harden: tidak tersedia di sistem ini (mis. Windows) dengan pustaka standar saja.
func harden(verbose bool) {
	if verbose {
		fmt.Fprintln(os.Stderr, "xueue: peringatan: kebersihan memori (tanpa dump, kunci RAM) tidak tersedia di sistem ini")
	}
}
