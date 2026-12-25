//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// devEncrypted: apakah blok device (major:minor) adalah dm-crypt, langsung atau di bawahnya (LVM di atas LUKS).
func devEncrypted(majmin string, depth int) (bool, string) {
	base := "/sys/dev/block/" + majmin
	if uuid := readTrim(base + "/dm/uuid"); strings.HasPrefix(uuid, "CRYPT-") {
		return true, readTrim(base + "/dm/name")
	}
	if depth > 4 {
		return false, ""
	}
	slaves, _ := os.ReadDir(base + "/slaves")
	for _, s := range slaves {
		if mm := readTrim(filepath.Join(base, "slaves", s.Name(), "dev")); mm != "" {
			if ok, n := devEncrypted(mm, depth+1); ok {
				return true, n
			}
		}
	}
	// partisi: cek induknya tidak perlu; dm-crypt selalu muncul sebagai dm-*
	return false, readTrim(base + "/uevent")
}

// mountSource mencari device sumber mount yang memuat path (dari /proc/self/mountinfo, kecocokan terpanjang).
func mountSource(path string) (majmin, source, fstype string) {
	data := readTrim("/proc/self/mountinfo")
	best := -1
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		mp := f[4]
		if (path == mp || strings.HasPrefix(path, strings.TrimSuffix(mp, "/")+"/") || mp == "/") && len(mp) > best {
			sep := 6
			for sep < len(f) && f[sep] != "-" {
				sep++
			}
			if sep+2 < len(f) {
				best, majmin, fstype, source = len(mp), f[2], f[sep+1], f[sep+2]
			}
		}
	}
	return
}

func blockMajMin(dev string) string {
	var st syscall.Stat_t
	if syscall.Stat(dev, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFBLK {
		return ""
	}
	return fmt.Sprintf("%d:%d", uint64(st.Rdev)>>8&0xfff, uint64(st.Rdev)&0xff|(uint64(st.Rdev)>>12)&0xfff00)
}

func platformChecks() []finding {
	var fs []finding
	// swap
	swaps := strings.Split(readTrim("/proc/swaps"), "\n")
	unenc := 0
	if len(swaps) <= 1 {
		fs = append(fs, finding{"OK", "tidak ada swap aktif", ""})
	}
	for _, l := range swaps[1:] {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		name, typ := f[0], f[1]
		switch {
		case strings.HasPrefix(filepath.Base(name), "zram"):
			fs = append(fs, finding{"OK", "swap " + name + " adalah zram (hanya di RAM, tidak pernah ke disk)", ""})
		case typ == "partition":
			if ok, n := devEncrypted(blockMajMin(name), 0); ok {
				fs = append(fs, finding{"OK", "swap " + name + " terenkripsi (dm-crypt " + n + ")", ""})
			} else {
				unenc++
				fs = append(fs, finding{"PERINGATAN", "swap " + name + " TIDAK terenkripsi: isi RAM (termasuk kunci) bisa tertulis ke disk",
					"pakai zram, swap terenkripsi (LUKS/cryptswap), atau matikan swap: sudo swapoff " + name})
			}
		default: // swapfile
			mm, src, _ := mountSource(name)
			if ok, n := devEncrypted(mm, 0); ok {
				fs = append(fs, finding{"OK", "swapfile " + name + " berada di disk terenkripsi (" + n + ")", ""})
			} else if ok2, n2 := devEncrypted(blockMajMin(src), 0); ok2 {
				fs = append(fs, finding{"OK", "swapfile " + name + " berada di disk terenkripsi (" + n2 + ")", ""})
			} else {
				unenc++
				fs = append(fs, finding{"PERINGATAN", "swapfile " + name + " di " + src + " yang tampaknya tidak terenkripsi",
					"pindahkan ke disk terenkripsi, pakai zram, atau matikan: sudo swapoff " + name})
			}
		}
	}
	// hibernasi
	if strings.Contains(readTrim("/sys/power/state"), "disk") && strings.Contains(readTrim("/proc/cmdline"), "resume=") {
		lvl := "INFO"
		msg := "hibernasi aktif: seluruh isi RAM ditulis ke disk saat hibernasi"
		if unenc > 0 {
			lvl, msg = "PERINGATAN", msg+" dan swap tidak terenkripsi"
		}
		fs = append(fs, finding{lvl, msg, "pastikan swap/resume di disk terenkripsi, atau jangan hibernasi saat memproses data rahasia"})
	}
	// enkripsi disk tempat home
	home, _ := os.UserHomeDir()
	if mm, src, fst := mountSource(home); mm != "" {
		ok, n := devEncrypted(mm, 0)
		if !ok {
			ok, n = devEncrypted(blockMajMin(src), 0)
		}
		if ok {
			fs = append(fs, finding{"OK", "folder home ada di disk terenkripsi (" + n + ", " + fst + ")", ""})
		} else {
			fs = append(fs, finding{"PERINGATAN", "folder home (" + src + ", " + fst + ") tampaknya tidak di disk terenkripsi: file kunci (.xsk, key) terbaca bila laptop dicuri",
				"aktifkan enkripsi disk penuh (LUKS) saat instal ulang, atau simpan kunci di media terenkripsi / sebagai file password XPW1"})
		}
	}
	// core dump
	cp := readTrim("/proc/sys/kernel/core_pattern")
	var lim syscall.Rlimit
	syscall.Getrlimit(syscall.RLIMIT_CORE, &lim)
	if lim.Cur == 0 {
		fs = append(fs, finding{"OK", "core dump dimatikan untuk shell ini (ulimit -c 0)", ""})
	} else {
		where := "file core"
		if strings.HasPrefix(cp, "|") {
			where = "ditangkap " + strings.Fields(strings.TrimPrefix(cp, "|"))[0] + " (biasanya disimpan di disk)"
		}
		fs = append(fs, finding{"INFO", "core dump aktif (" + where + "); xueue level 6 / -harden mematikannya untuk dirinya sendiri",
			"untuk semua program: ulimit -c 0, atau Storage=none di /etc/systemd/coredump.conf"})
	}
	// ptrace
	switch readTrim("/proc/sys/kernel/yama/ptrace_scope") {
	case "0":
		fs = append(fs, finding{"PERINGATAN", "ptrace_scope = 0: program apa pun milik user yang sama bisa membaca memori proses lain",
			"echo 1 | sudo tee /proc/sys/kernel/yama/ptrace_scope (dan simpan di /etc/sysctl.d)"})
	case "":
		fs = append(fs, finding{"INFO", "Yama ptrace_scope tidak tersedia; xueue -harden tetap membuat prosesnya non-dumpable", ""})
	default:
		fs = append(fs, finding{"OK", "ptrace dibatasi (ptrace_scope >= 1)", ""})
	}
	// batas mlock
	var ml syscall.Rlimit
	if syscall.Getrlimit(8, &ml) == nil {
		if ml.Cur == ^uint64(0) || ml.Cur >= 1<<30 {
			fs = append(fs, finding{"OK", "batas mlock besar: -harden bisa mengunci seluruh memori proses", ""})
		} else {
			fs = append(fs, finding{"INFO", fmt.Sprintf("batas mlock %d KiB: cukup untuk arena kunci, tidak cukup untuk mengunci seluruh proses (-harden memberi peringatan)", ml.Cur>>10),
				"opsional: ulimit -l unlimited (butuh izin) bila ingin seluruh memori proses dikunci"})
		}
	}
	return fs
}
