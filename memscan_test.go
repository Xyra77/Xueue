//go:build linux

package xueue

// Pengukur sisa kunci di memori. Proses anak (biner tes ini sendiri) mengenkripsi dengan master key dan salt
// yang diketahui, memanggil Close, menjalankan GC, lalu diam. Proses induk menghitung semua kunci turunan yang
// SEHARUSNYA sudah tidak ada (K0, PRK, mask, kunci rantai dan kunci enkripsi tiap epoch) dan memindai seluruh
// memori yang bisa dibaca di proses anak lewat /proc/<pid>/mem. Kunci yang dihitung induk ada di memori induk,
// bukan anak, jadi tidak ikut terhitung.
//
//	XUEUE_MEMSCAN=1 go test -run TestMemScan -v .
//	XUEUE_MEMSCAN=1 GOEXPERIMENT=runtimesecret go test -run TestMemScan -v .

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

const memscanEpochs = 16

func memscanKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(0xA0 + i*7)
	}
	return k
}

func memscanSalt() []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = byte(0x55 ^ i*3)
	}
	return s
}

func TestMain(m *testing.M) {
	if mode := os.Getenv("XUEUE_MEMSCAN_CHILD"); mode != "" {
		memscanChild(mode)
		return
	}
	os.Exit(m.Run())
}

func memscanChild(mode string) {
	key := memscanKey()
	data := make([]byte, memscanEpochs<<16-1000) // 16 potongan 64 KiB => 16 epoch di level 5
	switch mode {
	case "xue2":
		w, err := NewSecureWriter(io.Discard, key, &SecureOptions{Level: 5, Workers: 2, Rand: bytes.NewReader(memscanSalt())})
		if err != nil {
			panic(err)
		}
		w.Write(data)
		w.Close()
	case "ratchet": // hanya penurunan kunci, tanpa enkripsi (untuk bisection)
		h12 := secureHeader(5, defaultLog2Chunk, 0, PasswordParams{})
		k := deriveSecure(key, h12, memscanSalt())
		d := dualRatchet{kx: newLockedKey(k.k0x), ks: newLockedKey(k.k0s), interval: 1, rounds: 32}
		for i := uint64(0); i < memscanEpochs; i++ {
			d.forChunk(i)
			d.retire()
		}
		d.wipe()
	case "ratchetX": // hanya rantai Xueue
		h12 := secureHeader(5, defaultLog2Chunk, 0, PasswordParams{})
		k := deriveSecure(key, h12, memscanSalt())
		kx := k.k0x
		for i := 0; i < memscanEpochs; i++ {
			if i > 0 {
				n := xmac(kx, "XUE2/pivot", nil)
				wipeBytes(kx)
				kx = n
			}
			ex := xmac(kx, "XUE2/enc", nil)
			a := newAEAD2(ex, 32)
			wipeBytes(ex)
			a.k = [4]uint64{}
		}
		wipeBytes(kx)
	case "ae2main", "ae2go": // XUE-AE2 dengan kunci enc tiap epoch, di goroutine utama atau goroutine baru
		h12 := secureHeader(5, defaultLog2Chunk, 0, PasswordParams{})
		k := deriveSecure(key, h12, memscanSalt())
		kx := k.k0x
		buf := make([]byte, 1<<16)
		out := make([]byte, 1<<16+TagSize)
		for i := 0; i < memscanEpochs; i++ {
			if i > 0 {
				n := xmac(kx, "XUE2/pivot", nil)
				wipeBytes(kx)
				kx = n
			}
			ex := xmac(kx, "XUE2/enc", nil)
			a := newAEAD2(ex, 32)
			wipeBytes(ex)
			var n16 [16]byte
			if mode == "ae2main" {
				a.sealInto(out, n16[:], buf, nil)
			} else {
				done := make(chan bool)
				go func() { a.sealInto(out, n16[:], buf, nil); done <- true }()
				<-done
			}
			a.k = [4]uint64{}
		}
		wipeBytes(kx)
	case "xue1":
		w, err := NewStreamWriter(io.Discard, key, &StreamOptions{Level: 5, Workers: 2, Rand: bytes.NewReader(memscanSalt()[:24])})
		if err != nil {
			panic(err)
		}
		w.Write(data)
		w.Close()
	}
	wipeBytes(key)
	runtime.GC()
	runtime.GC()
	debug.FreeOSMemory()
	fmt.Println("SIAP")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

type memTarget struct {
	name string
	val  []byte
}

// memscanTargets menghitung kunci turunan yang seharusnya sudah terhapus di proses anak.
func memscanTargets(mode string) []memTarget {
	key, salt := memscanKey(), memscanSalt()
	var t []memTarget
	add := func(name string, v []byte) { t = append(t, memTarget{name, bytes.Clone(v)}) }
	add("master", key)
	switch mode {
	case "xue2", "ratchet", "ratchetX", "ae2main", "ae2go":
		lv, _ := SecureLevelParams(5)
		h12 := secureHeader(5, defaultLog2Chunk, 0, PasswordParams{})
		k := deriveSecure(key, h12, salt)
		add("PRK", hkdfExtract(salt, key))
		add("mask", k.mask[:32])
		kx, ks := k.k0x, k.k0s
		for e := 0; e < memscanEpochs; e++ {
			if e > 0 && uint64(e)%uint64(lv.PivotEvery) == 0 {
				kx, ks = xmac(kx, "XUE2/pivot", nil), hkdfExpand(ks, []byte("XUE2/pivot"), 32)
			}
			add(fmt.Sprintf("rantaiX[%d]", e), kx)
			add(fmt.Sprintf("rantaiS[%d]", e), ks)
			add(fmt.Sprintf("encX[%d]", e), xmac(kx, "XUE2/enc", nil))
			add(fmt.Sprintf("encS(AES)[%d]", e), hkdfExpand(ks, []byte("XUE2/enc"), 32))
		}
	case "xue1":
		hdr := make([]byte, 32)
		copy(hdr, "XUE1")
		hdr[4], hdr[5], hdr[6] = 1, 5, defaultLog2Chunk
		copy(hdr[8:], salt[:24])
		k0, _, _ := famXUE1.setup(key, hdr, nil)
		c := k0[:]
		for e := 0; e < memscanEpochs; e++ {
			if e > 0 {
				n := famXUE1.kdf(c, "pivot", nil)
				c = n[:]
			}
			add(fmt.Sprintf("rantai[%d]", e), c)
			en := famXUE1.kdf(c, "enc", nil)
			add(fmt.Sprintf("enc[%d]", e), en[:])
		}
	}
	return t
}

// scanMem membaca semua region yang bisa dibaca di proses pid dan menghitung kemunculan tiap target (32 byte).
func scanMem(t *testing.T, pid int, targets []memTarget) (map[string]int, int64) {
	byPrefix := map[uint64][]int{}
	hashes := make([][32]byte, len(targets))
	for i, tg := range targets {
		byPrefix[binary.LittleEndian.Uint64(tg.val)] = append(byPrefix[binary.LittleEndian.Uint64(tg.val)], i)
		hashes[i] = sha256.Sum256(tg.val)
	}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Skip("tidak bisa membaca maps:", err)
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Skip("tidak bisa membuka mem proses anak:", err)
	}
	defer mem.Close()
	found := map[string]int{}
	var scanned int64
	buf := make([]byte, 1<<20+31)
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[1][0] != 'r' || (len(f) >= 6 && (f[5] == "[vvar]" || f[5] == "[vsyscall]" || f[5] == "[vvar_vclock]")) {
			continue
		}
		ad := strings.Split(f[0], "-")
		lo, _ := strconv.ParseUint(ad[0], 16, 64)
		hi, _ := strconv.ParseUint(ad[1], 16, 64)
		for off := lo; off < hi; off += 1 << 20 {
			n := min(uint64(len(buf)), hi-off)
			k, err := mem.ReadAt(buf[:n], int64(off))
			if k <= 0 && err != nil {
				break
			}
			scanned += int64(k)
			b := buf[:k]
			for i := 0; i+32 <= len(b); i++ {
				if idx, ok := byPrefix[binary.LittleEndian.Uint64(b[i:])]; ok {
					h := sha256.Sum256(b[i : i+32])
					for _, j := range idx {
						if h == hashes[j] {
							found[targets[j].name]++
							if os.Getenv("XUEUE_MEMSCAN_DEBUG") != "" && strings.HasPrefix(targets[j].name, "encX") && i+48 <= len(b) {
								t.Logf("  %s @%#x region %s: setelahnya % x", targets[j].name, off+uint64(i), f[0], b[i+32:i+48])
							}
						}
					}
				}
			}
		}
	}
	return found, scanned
}

func TestMemScan(t *testing.T) {
	if os.Getenv("XUEUE_MEMSCAN") == "" {
		t.Skip("pengukuran: jalankan dengan XUEUE_MEMSCAN=1")
	}
	modes := []string{"xue1", "xue2"}
	if m := os.Getenv("XUEUE_MEMSCAN_MODES"); m != "" {
		modes = strings.Split(m, ",")
	}
	for _, mode := range modes {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "XUEUE_MEMSCAN_CHILD="+mode)
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		if strings.TrimSpace(line) != "SIAP" {
			t.Fatalf("anak tidak siap: %q", line)
		}
		targets := memscanTargets(mode)
		found, scanned := scanMem(t, cmd.Process.Pid, targets)
		stdin.Write([]byte("\n"))
		cmd.Wait()
		total, kinds := 0, map[string]int{}
		for name, n := range found {
			total += n
			kind := name
			if i := strings.IndexByte(name, '['); i >= 0 {
				kind = name[:i]
			}
			kinds[kind] += n
		}
		t.Logf("%s: %d target, memori dipindai %.1f MiB, salinan ditemukan %d, per jenis %v",
			mode, len(targets), float64(scanned)/(1<<20), total, kinds)
		// XUEUE_MEMSCAN_STRICT=1: gagal bila ada sisa. Dipakai CI untuk build runtimesecret (hasil terukur: 0),
		// dan untuk XUE1 di build biasa (juga 0). XUE2 build biasa masih menyisakan status internal AES/HMAC.
		if os.Getenv("XUEUE_MEMSCAN_STRICT") == "1" && total > 0 && (SecretErasure || mode == "xue1") {
			t.Errorf("%s: %d salinan kunci tertinggal (%v)", mode, total, kinds)
		}
	}
}
