package xueue

// Arena kecil untuk kunci rantai yang hidup lama (sepanjang stream). Di Linux arena ini berada di luar heap
// Go (mmap), dikunci di RAM (mlock: tidak pernah masuk swap), dikecualikan dari core dump (MADV_DONTDUMP),
// dan terlihat nol di proses anak hasil fork (MADV_WIPEONFORK). 64 KiB muat dalam batas mlock bawaan
// (biasanya 8 MiB), berbeda dengan mlockall seluruh proses. Bila tidak tersedia, jatuh ke heap biasa.

import "sync"

const (
	lockedSlot  = 64
	lockedSlots = 1024 // 64 KiB
)

type lockedArena struct {
	once   sync.Once
	mu     sync.Mutex
	mem    []byte
	free   []int
	locked bool // berhasil di-mlock
}

var arena lockedArena

// lockedKey: kunci di slot arena (atau di heap bila arena tidak tersedia/penuh).
type lockedKey struct {
	b   []byte
	off int // -1 = heap
}

func (a *lockedArena) init() {
	a.once.Do(func() {
		mem, locked := platformLockedAlloc(lockedSlot * lockedSlots)
		if mem == nil {
			return
		}
		a.mem, a.locked = mem, locked
		for i := lockedSlots - 1; i >= 0; i-- {
			a.free = append(a.free, i*lockedSlot)
		}
	})
}

// newLockedKey menyalin src (<= 64 byte) ke slot baru dan menghapus src.
func newLockedKey(src []byte) *lockedKey {
	arena.init()
	arena.mu.Lock()
	var k *lockedKey
	if n := len(arena.free); n > 0 && len(src) <= lockedSlot {
		off := arena.free[n-1]
		arena.free = arena.free[:n-1]
		k = &lockedKey{b: arena.mem[off : off+len(src) : off+len(src)], off: off}
	}
	arena.mu.Unlock()
	if k == nil {
		k = &lockedKey{b: make([]byte, len(src)), off: -1}
	}
	copy(k.b, src)
	wipeBytes(src)
	return k
}

// replace menimpa isi kunci dengan src (panjang sama) lalu menghapus src.
func (k *lockedKey) replace(src []byte) {
	copy(k.b, src)
	wipeBytes(src)
}

// free menghapus isi dan mengembalikan slot. Aman dipanggil berkali-kali.
func (k *lockedKey) free() {
	if k == nil || k.b == nil {
		return
	}
	wipeBytes(k.b)
	if k.off >= 0 {
		arena.mu.Lock()
		arena.free = append(arena.free, k.off)
		arena.mu.Unlock()
	}
	k.b = nil
}

// LockedMemoryStatus melaporkan apakah arena kunci tersedia dan terkunci di RAM (untuk xueue doctor).
func LockedMemoryStatus() (available, locked bool) {
	arena.init()
	return arena.mem != nil, arena.locked
}
