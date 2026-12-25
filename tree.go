package xueue

// XUE-TH: hash pohon untuk data besar, daun dikerjakan paralel.
//
//	cv_i = XUE-H dengan IV 'T' (panjang 48) atas i (8 byte LE) || daun_i      (daun 16 KiB)
//	akar = XUE-H dengan IV 'U' (panjang = size) atas cv_0 || ... || cv_{n-1} || n (8 byte LE) || panjang total (8 byte LE)
//
// Data kosong = satu daun kosong. Nilai rantai 48 byte menjaga keamanan tabrakan setara XUE-H (capacity 384 bit).
// Hasil XUE-TH BERBEDA dari XUE-H untuk data yang sama: keduanya fungsi yang terpisah.

import (
	"encoding/binary"
	"hash"
	"sync"
)

const (
	algLeaf = 0x54 // 'T'
	algRoot = 0x55 // 'U'
	// TreeLeafSize: ukuran daun XUE-TH, byte.
	TreeLeafSize = 16384
	treeCV       = 48
)

func leafCV(i uint64, data []byte, out *[treeCV]byte) {
	var d digest
	d.init(treeCV, Rounds)
	d.iv = ivState(algLeaf, Rounds, treeCV, 0, 0)
	d.s = d.iv
	var ib [8]byte
	binary.LittleEndian.PutUint64(ib[:], i)
	d.Write(ib[:])
	d.Write(data)
	d.sumInto(out[:])
}

type treeHash struct {
	root    digest
	buf     []byte
	cvs     [][treeCV]byte
	leaves  uint64
	total   uint64
	workers int
	batch   int // daun per batch
}

// NewTreeHash membuat XUE-TH dengan digest size byte (1..255), daun dikerjakan di semua core.
func NewTreeHash(size int) (hash.Hash, error) { return NewTreeHashWorkers(size, 0) }

// NewTreeHashWorkers sama dengan NewTreeHash dengan jumlah goroutine tertentu (0 = semua core).
// Hasilnya identik berapa pun jumlah worker.
func NewTreeHashWorkers(size, workers int) (hash.Hash, error) {
	if size < 1 || size > MaxHashSize {
		return nil, errHashSize
	}
	o := StreamOptions{Workers: workers}
	w := o.workers()
	t := &treeHash{workers: w, batch: 4 * w}
	t.root.init(size, Rounds)
	t.root.iv = ivState(algRoot, Rounds, byte(size), 0, 0)
	t.root.s = t.root.iv
	t.buf = make([]byte, 0, t.batch*TreeLeafSize)
	t.cvs = make([][treeCV]byte, t.batch)
	return t, nil
}

// SumTree menghitung XUE-TH dari data.
func SumTree(data []byte, size int) ([]byte, error) {
	h, err := NewTreeHash(size)
	if err != nil {
		return nil, err
	}
	h.Write(data)
	return h.Sum(nil), nil
}

func (t *treeHash) Size() int      { return t.root.size }
func (t *treeHash) BlockSize() int { return TreeLeafSize }

func (t *treeHash) Reset() {
	t.root.Reset()
	t.buf = t.buf[:0]
	t.leaves, t.total = 0, 0
}

// hashLeaves meng-hash data (dipecah per daun) secara paralel dan menyerap cv-nya ke root, berurutan.
func (t *treeHash) hashLeaves(root *digest, data []byte, first uint64) uint64 {
	n := (len(data) + TreeLeafSize - 1) / TreeLeafSize
	if n == 0 {
		n = 1 // daun kosong (hanya untuk data kosong)
	}
	for start := 0; start < n; start += len(t.cvs) {
		end := min(start+len(t.cvs), n)
		do := func(i int) {
			lo := min(i*TreeLeafSize, len(data))
			hi := min(lo+TreeLeafSize, len(data))
			leafCV(first+uint64(i), data[lo:hi], &t.cvs[i-start])
		}
		w := min(t.workers, end-start)
		if w <= 1 {
			for i := start; i < end; i++ {
				do(i)
			}
		} else {
			var wg sync.WaitGroup
			for g := 0; g < w; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					for i := start + g; i < end; i += w {
						do(i)
					}
				}(g)
			}
			wg.Wait()
		}
		for i := start; i < end; i++ {
			root.Write(t.cvs[i-start][:])
		}
	}
	return uint64(n)
}

func (t *treeHash) Write(p []byte) (int, error) {
	n := len(p)
	t.total += uint64(n)
	bb := t.batch * TreeLeafSize
	if len(t.buf) > 0 {
		c := min(bb-len(t.buf), len(p))
		t.buf = append(t.buf, p[:c]...)
		p = p[c:]
		if len(t.buf) == bb {
			t.leaves += t.hashLeaves(&t.root, t.buf, t.leaves)
			t.buf = t.buf[:0]
		}
	}
	for len(p) >= bb { // langsung dari p tanpa salin
		t.leaves += t.hashLeaves(&t.root, p[:bb], t.leaves)
		p = p[bb:]
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

// Sum tidak mengubah state: daun yang tertunda di-hash ke salinan root.
func (t *treeHash) Sum(in []byte) []byte {
	r := t.root
	leaves := t.leaves
	if len(t.buf) > 0 || t.total == 0 {
		leaves += t.hashLeaves(&r, t.buf, t.leaves)
	}
	var tail [16]byte
	binary.LittleEndian.PutUint64(tail[0:], leaves)
	binary.LittleEndian.PutUint64(tail[8:], t.total)
	r.Write(tail[:])
	out := make([]byte, r.size)
	r.sumInto(out)
	return append(in, out...)
}
