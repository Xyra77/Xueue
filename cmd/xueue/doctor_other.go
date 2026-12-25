//go:build !linux

package main

func platformChecks() []finding {
	return []finding{{"INFO", "pemeriksaan swap, hibernasi, enkripsi disk, core dump, dan ptrace hanya tersedia di Linux",
		"Windows: aktifkan BitLocker dan pertimbangkan mematikan hibernasi (powercfg /h off); macOS: FileVault"}}
}
