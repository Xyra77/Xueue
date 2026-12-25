//go:build !linux

package xueue

// Di luar Linux arena tidak tersedia dengan pustaka standar saja; kunci rantai memakai heap biasa.
func platformLockedAlloc(n int) ([]byte, bool) { return nil, false }
