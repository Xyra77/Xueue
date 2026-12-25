package xueue

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
)

// XUE-SIG: tanda tangan hash-based BERSTATUS (gaya XMSS/SPHINCS+ "simple") di atas XUE-H.
//
//   - WOTS+ dengan w=16: 64 digit pesan + 3 digit checksum = 67 rantai, simpul 32 byte.
//   - Satu pohon Merkle setinggi h (default CLI 10 => 1024 tanda tangan, h maksimum 16).
//   - Semua hash = XUE-H 256 bit dengan blok pertama berupa ADRS (tipe + alamat), sehingga
//     keluarga fungsi (rantai, kompresi kunci publik, simpul pohon, PRF, hash pesan) terpisah.
//
// KEAMANAN: hanya bergantung pada XUE-H (tahan preimage / second-preimage / PRF), tanpa asumsi
// aljabar. Itu sebabnya tahan komputer kuantum sejauh XUE-H memang kuat, dan XUE-H masih EKSPERIMENTAL.
// BERSTATUS: tiap indeks daun HANYA BOLEH dipakai sekali. Simpan state kunci privat ke disk SEBELUM
// tanda tangan dilepas (CLI melakukannya). Memakai ulang indeks mematahkan keamanan.
const (
	MinHeight = 1
	MaxHeight = 16

	sigN     = 32 // panjang simpul/hash, byte
	wotsLen1 = 64 // 256 bit / 4 bit
	wotsLen2 = 3  // checksum maks 64*15 = 960 < 4096 => 3 digit 4-bit
	wotsLen  = wotsLen1 + wotsLen2

	adrsWotsHash = 0
	adrsWotsPK   = 1
	adrsTree     = 2
	adrsPRF      = 3
	adrsPRFMsg   = 4
	adrsHMsg     = 5
)

// ErrExhausted: semua indeks daun sudah terpakai.
var ErrExhausted = errors.New("xueue: kunci tanda tangan habis, semua indeks sudah dipakai")

type node [sigN]byte

type adrs struct{ typ, a, b, c uint32 }

func (x adrs) put(b []byte) {
	binary.LittleEndian.PutUint32(b[0:], x.typ)
	binary.LittleEndian.PutUint32(b[4:], x.a)
	binary.LittleEndian.PutUint32(b[8:], x.b)
	binary.LittleEndian.PutUint32(b[12:], x.c)
}

func hashParts(a adrs, parts ...[]byte) (out node) {
	var d digest
	d.init(sigN, Rounds)
	var ab [16]byte
	a.put(ab[:])
	d.Write(ab[:])
	for _, p := range parts {
		d.Write(p)
	}
	d.sumInto(out[:])
	return
}

func hashNodes(pkSeed *node, a adrs, xs []node) (out node) {
	var d digest
	d.init(sigN, Rounds)
	var ab [16]byte
	a.put(ab[:])
	d.Write(ab[:])
	d.Write(pkSeed[:])
	for i := range xs {
		d.Write(xs[i][:])
	}
	d.sumInto(out[:])
	return
}

func prf(skSeed, pkSeed *node, leaf, ch uint32) node {
	return hashParts(adrs{adrsPRF, leaf, ch, 0}, skSeed[:], pkSeed[:])
}

func chain(pkSeed *node, leaf, ch uint32, x node, start, steps int) node {
	for j := start; j < start+steps; j++ {
		x = hashParts(adrs{adrsWotsHash, leaf, ch, uint32(j)}, pkSeed[:], x[:])
	}
	return x
}

func treeNode(pkSeed *node, z, i int, l, r *node) node {
	return hashParts(adrs{adrsTree, 0, uint32(z), uint32(i)}, pkSeed[:], l[:], r[:])
}

// baseW memecah digest 256 bit jadi 64 digit 4-bit, lalu menambah 3 digit checksum.
func baseW(m *node) (d [wotsLen]uint8) {
	for i := 0; i < sigN; i++ {
		d[2*i] = m[i] >> 4
		d[2*i+1] = m[i] & 15
	}
	var cs uint32
	for i := 0; i < wotsLen1; i++ {
		cs += uint32(15 - d[i])
	}
	d[wotsLen1] = uint8(cs >> 8 & 15)
	d[wotsLen1+1] = uint8(cs >> 4 & 15)
	d[wotsLen1+2] = uint8(cs & 15)
	return
}

func leafNode(skSeed, pkSeed *node, leaf uint32) node {
	var pks [wotsLen]node
	for i := 0; i < wotsLen; i++ {
		sk := prf(skSeed, pkSeed, leaf, uint32(i))
		pks[i] = chain(pkSeed, leaf, uint32(i), sk, 0, 15)
	}
	return hashNodes(pkSeed, adrs{adrsWotsPK, leaf, 0, 0}, pks[:])
}

func buildTree(skSeed, pkSeed *node, height int) [][]node {
	n := 1 << height
	levels := make([][]node, height+1)
	levels[0] = make([]node, n)
	workers := runtime.GOMAXPROCS(0)
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += workers {
				levels[0][i] = leafNode(skSeed, pkSeed, uint32(i))
			}
		}(w)
	}
	wg.Wait()
	for z := 1; z <= height; z++ {
		levels[z] = make([]node, n>>z)
		for i := range levels[z] {
			levels[z][i] = treeNode(pkSeed, z, i, &levels[z-1][2*i], &levels[z-1][2*i+1])
		}
	}
	return levels
}

// PublicKey: kunci publik (akar pohon + seed publik). 70 byte bila diserialisasi.
type PublicKey struct {
	height int
	pkSeed node
	root   node
}

// PrivateKey: kunci privat berstatus. Aman dipakai dari banyak goroutine (indeks dipesan di bawah
// mutex), tapi JANGAN disalin dan jangan dimuat dari file yang sama oleh dua proses sekaligus.
type PrivateKey struct {
	mu                    sync.Mutex
	height                int
	idx                   uint32
	wiped                 bool
	skSeed, skPRF, pkSeed node
	levels                [][]node
}

// SeedSize: panjang seed untuk NewPrivateKeyFromSeed (skSeed || skPRF || pkSeed).
const SeedSize = 96

func checkHeight(h int) error {
	if h < MinHeight || h > MaxHeight {
		return errors.New("xueue: tinggi pohon harus 1..16")
	}
	return nil
}

// NewPrivateKeyFromSeed membangkitkan kunci dari seed 96 byte (deterministik; untuk uji / pemulihan).
func NewPrivateKeyFromSeed(seed []byte, height int) (*PrivateKey, error) {
	if err := checkHeight(height); err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, errors.New("xueue: seed harus 96 byte")
	}
	k := &PrivateKey{height: height}
	copy(k.skSeed[:], seed[0:32])
	copy(k.skPRF[:], seed[32:64])
	copy(k.pkSeed[:], seed[64:96])
	k.levels = buildTree(&k.skSeed, &k.pkSeed, height)
	return k, nil
}

// GenerateKey membangkitkan kunci baru dengan sumber acak rand (mis. crypto/rand.Reader).
func GenerateKey(rand io.Reader, height int) (*PrivateKey, error) {
	var seed [SeedSize]byte
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return nil, err
	}
	k, err := NewPrivateKeyFromSeed(seed[:], height)
	seed = [SeedSize]byte{}
	return k, err
}

func (k *PrivateKey) Height() int { return k.height }
func (k *PrivateKey) Remaining() uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return uint32(1)<<k.height - k.idx
}

func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{height: k.height, pkSeed: k.pkSeed, root: k.levels[k.height][0]}
}

// ErrWiped: kunci sudah dihapus dengan Wipe, tidak bisa dipakai menandatangani lagi.
var ErrWiped = errors.New("xueue: kunci privat sudah di-Wipe")

// Wipe menghapus seed dari memori (best effort). Sign sesudahnya mengembalikan ErrWiped.
func (k *PrivateKey) Wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.skSeed, k.skPRF = node{}, node{}
	k.wiped = true
}

// SignatureSize: ukuran tanda tangan untuk pohon setinggi height: 4 + 32 + 67*32 + height*32 byte.
func SignatureSize(height int) int { return 4 + sigN + wotsLen*sigN + height*sigN }

// Sign menandatangani msg dengan indeks daun berikutnya. Indeks dinaikkan SEBELUM tanda tangan
// dikembalikan: simpan state kunci (MarshalBinary) ke disk sebelum menyebarkan tanda tangan.
func (k *PrivateKey) Sign(msg []byte) ([]byte, error) {
	return k.SignReader(bytes.NewReader(msg))
}

// SignReader sama dengan Sign tapi membaca pesan dari r dengan memori tetap. Pesan dibaca dua kali
// (r di-Seek ke awal di antaranya), karena randomizer R harus dihitung sebelum digest pesan.
// Bila pembacaan gagal setelah indeks dipesan, indeks itu hangus (gagal-aman, tidak dipakai ulang).
// Hasilnya identik byte demi byte dengan Sign atas isi yang sama.
func (k *PrivateKey) SignReader(r io.ReadSeeker) ([]byte, error) {
	k.mu.Lock()
	if k.wiped {
		k.mu.Unlock()
		return nil, ErrWiped
	}
	if k.idx >= uint32(1)<<k.height {
		k.mu.Unlock()
		return nil, ErrExhausted
	}
	idx := k.idx // indeks dipesan secara atomik: dua goroutine tidak pernah mendapat indeks yang sama
	k.idx++
	k.mu.Unlock()

	var sig []byte
	var err error
	secretDo(func() { prepareStack(); sig, err = k.signIndex(idx, r) })
	return sig, err
}

// signIndex menandatangani dengan indeks yang sudah dipesan (dijalankan di dalam secretDo).
func (k *PrivateKey) signIndex(idx uint32, r io.ReadSeeker) ([]byte, error) {
	defer burnStack()
	start, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	R, err := hashStream(adrs{adrsPRFMsg, idx, 0, 0}, r, k.skPRF[:])
	if err != nil {
		return nil, err
	}
	if _, err := r.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	root := k.levels[k.height][0]
	dig, err := hashStream(adrs{adrsHMsg, idx, 0, 0}, r, R[:], k.pkSeed[:], root[:])
	if err != nil {
		return nil, err
	}
	d := baseW(&dig)
	sig := make([]byte, 0, SignatureSize(k.height))
	sig = binary.LittleEndian.AppendUint32(sig, idx)
	sig = append(sig, R[:]...)
	for i := 0; i < wotsLen; i++ {
		sk := prf(&k.skSeed, &k.pkSeed, idx, uint32(i))
		s := chain(&k.pkSeed, idx, uint32(i), sk, 0, int(d[i]))
		sig = append(sig, s[:]...)
	}
	pos := idx
	for z := 0; z < k.height; z++ {
		sib := k.levels[z][pos^1]
		sig = append(sig, sib[:]...)
		pos >>= 1
	}
	// cek mandiri atas digest yang sama (tanpa membaca pesan lagi): menangkap state rusak /
	// kesalahan perhitungan sebelum tanda tangan dilepas
	if !verifyDigest(k.Public(), &dig, sig) {
		return nil, errors.New("xueue: cek mandiri tanda tangan gagal (state kunci rusak?)")
	}
	return sig, nil
}

// hashStream = XUE-H 256 bit atas ADRS || prefix... || isi r.
func hashStream(a adrs, r io.Reader, prefix ...[]byte) (out node, err error) {
	var d digest
	d.init(sigN, Rounds)
	var ab [16]byte
	a.put(ab[:])
	d.Write(ab[:])
	for _, p := range prefix {
		d.Write(p)
	}
	if _, err = io.Copy(&d, r); err != nil {
		return
	}
	d.sumInto(out[:])
	return
}

// Verify memeriksa tanda tangan sig atas msg terhadap kunci publik pub.
func Verify(pub *PublicKey, msg, sig []byte) bool {
	ok, _ := VerifyReader(pub, bytes.NewReader(msg), sig)
	return ok
}

// VerifyReader sama dengan Verify tapi membaca pesan dari r sekali jalan dengan memori tetap.
// err hanya untuk galat baca; tanda tangan tidak sah memberi (false, nil). Bentuk tanda tangan
// diperiksa sebelum pesan dibaca, jadi tanda tangan rusak tidak membuat r dibaca.
func VerifyReader(pub *PublicKey, r io.Reader, sig []byte) (bool, error) {
	if pub == nil || checkHeight(pub.height) != nil || len(sig) != SignatureSize(pub.height) {
		return false, nil
	}
	idx := binary.LittleEndian.Uint32(sig[0:4])
	if idx >= uint32(1)<<pub.height {
		return false, nil
	}
	dig, err := hashStream(adrs{adrsHMsg, idx, 0, 0}, r, sig[4:4+sigN], pub.pkSeed[:], pub.root[:])
	if err != nil {
		return false, err
	}
	return verifyDigest(pub, &dig, sig), nil
}

// verifyDigest memeriksa sig terhadap digest pesan yang sudah dihitung.
func verifyDigest(pub *PublicKey, dig *node, sig []byte) bool {
	h := pub.height
	if checkHeight(h) != nil || len(sig) != SignatureSize(h) {
		return false
	}
	idx := binary.LittleEndian.Uint32(sig[0:4])
	if idx >= uint32(1)<<h {
		return false
	}
	d := baseW(dig)
	off := 4 + sigN
	var pks [wotsLen]node
	for i := 0; i < wotsLen; i++ {
		var x node
		copy(x[:], sig[off:off+sigN])
		off += sigN
		pks[i] = chain(&pub.pkSeed, idx, uint32(i), x, int(d[i]), 15-int(d[i]))
	}
	cur := hashNodes(&pub.pkSeed, adrs{adrsWotsPK, idx, 0, 0}, pks[:])
	pos := idx
	for z := 0; z < h; z++ {
		var sib node
		copy(sib[:], sig[off:off+sigN])
		off += sigN
		if pos&1 == 0 {
			cur = treeNode(&pub.pkSeed, z+1, int(pos>>1), &cur, &sib)
		} else {
			cur = treeNode(&pub.pkSeed, z+1, int(pos>>1), &sib, &cur)
		}
		pos >>= 1
	}
	return subtle.ConstantTimeCompare(cur[:], pub.root[:]) == 1
}

var (
	magicPub  = [4]byte{'X', 'U', 'E', 'P'}
	magicPriv = [4]byte{'X', 'U', 'E', 'K'}
)

// Bytes: serialisasi kunci publik (70 byte): "XUEP", versi, tinggi, pkSeed, root.
func (p *PublicKey) Bytes() []byte {
	b := append([]byte(nil), magicPub[:]...)
	b = append(b, 1, byte(p.height))
	b = append(b, p.pkSeed[:]...)
	return append(b, p.root[:]...)
}

// ParsePublicKey membaca hasil Bytes.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != 6+2*sigN || string(b[:4]) != string(magicPub[:]) || b[4] != 1 || checkHeight(int(b[5])) != nil {
		return nil, errors.New("xueue: kunci publik tidak valid")
	}
	p := &PublicKey{height: int(b[5])}
	copy(p.pkSeed[:], b[6:6+sigN])
	copy(p.root[:], b[6+sigN:])
	return p, nil
}

// MarshalBinary menyerialisasi kunci privat beserta state (indeks berikutnya dan seluruh pohon).
func (k *PrivateKey) MarshalBinary() ([]byte, error) {
	k.mu.Lock()
	idx := k.idx
	k.mu.Unlock()
	b := append([]byte(nil), magicPriv[:]...)
	b = append(b, 1, byte(k.height))
	b = binary.LittleEndian.AppendUint32(b, idx)
	b = append(b, k.skSeed[:]...)
	b = append(b, k.skPRF[:]...)
	b = append(b, k.pkSeed[:]...)
	for _, lv := range k.levels {
		for i := range lv {
			b = append(b, lv[i][:]...)
		}
	}
	return b, nil
}

// ParsePrivateKey membaca hasil MarshalBinary dan memeriksa konsistensi pohon (simpul dalam dihitung ulang).
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) < 10 || string(b[:4]) != string(magicPriv[:]) || b[4] != 1 || checkHeight(int(b[5])) != nil {
		return nil, errors.New("xueue: kunci privat tidak valid")
	}
	h := int(b[5])
	nodes := (1 << (h + 1)) - 1
	if len(b) != 10+3*sigN+nodes*sigN {
		return nil, errors.New("xueue: panjang kunci privat salah")
	}
	k := &PrivateKey{height: h, idx: binary.LittleEndian.Uint32(b[6:10])}
	if k.idx > uint32(1)<<h {
		return nil, errors.New("xueue: indeks kunci privat di luar jangkauan")
	}
	copy(k.skSeed[:], b[10:10+sigN])
	copy(k.skPRF[:], b[10+sigN:10+2*sigN])
	copy(k.pkSeed[:], b[10+2*sigN:10+3*sigN])
	off := 10 + 3*sigN
	k.levels = make([][]node, h+1)
	for z := 0; z <= h; z++ {
		k.levels[z] = make([]node, (1<<h)>>z)
		for i := range k.levels[z] {
			copy(k.levels[z][i][:], b[off:off+sigN])
			off += sigN
		}
	}
	for z := 1; z <= h; z++ {
		for i := range k.levels[z] {
			if treeNode(&k.pkSeed, z, i, &k.levels[z-1][2*i], &k.levels[z-1][2*i+1]) != k.levels[z][i] {
				return nil, errors.New("xueue: pohon pada kunci privat tidak konsisten")
			}
		}
	}
	return k, nil
}
