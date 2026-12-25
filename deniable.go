package xueue

// XDN1: file yang bisa disangkal. Satu file punya dua slot berukuran sama. Tiap password membuka paling banyak satu
// slot; slot yang tidak dipakai diisi byte acak, yang tidak bisa dibedakan dari slot terenkripsi. Jadi pemilik bisa
// menyerahkan password "umpan" dan tidak ada yang bisa membuktikan ada isi kedua, karena file berisi satu isi pun
// tampak persis sama. Tidak ada magic, header, atau parameter yang terlihat: seluruh file tampak acak.
//
//   file   = salt (32) || slot0 || slot1           (kedua slot L byte, L = nChunk * (65536 + 16))
//   master = Argon2id(password, salt, t=3, m=64 MiB, p=4, 32)
//   k_j    = HKDF-SHA-512(master, salt, "XDN1/slot" || j, 32)
//   slot_j = potongan AES-256-GCM(k_j, u64be(i) || 0^4, AD = "XDN1" || salt || j || u64be nChunk) dari
//            u64be(panjang) || data || nol sampai nChunk * 65536
//   nChunk = 16 * 2^c: kelas kontainer 1, 2, 4, 8 ... MiB per slot, terkecil yang muat (atau Capacity pilihan)
//
// Slot isi dipilih acak. Ukuran file mengikuti KELAS kontainer, bukan panjang isi: dulu (0.2.0) ukuran dihitung dari
// panjang isi terbesar, sehingga penyerang yang tahu panjang umpan bisa membuktikan ada isi kedua (celah E).
// Batas jujur: penyangkalan tetap gagal bila isi asli jatuh di kelas yang lebih besar dari umpan tanpa Capacity
// eksplisit, atau bila penyerang melihat dua versi file yang sama dari waktu ke waktu (slot "kosong" ikut berubah).

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
)

const (
	dnChunk = 1 << 16
	dnCt    = dnChunk + 16
)

// parameter Argon2id XDN1 tetap (tidak disimpan di file agar tidak ada yang terlihat); variabel hanya untuk uji.
var dnArgon = Argon2Params{Time: 3, MemoryKiB: 64 * 1024, Parallelism: 4}

// DeniableContent: satu isi dan password-nya.
type DeniableContent struct {
	Password []byte
	Data     io.Reader
	Size     int64
}

func dnKeys(pw, salt []byte) ([2][]byte, error) {
	master, err := Argon2id(pw, salt, nil, nil, dnArgon, 32)
	if err != nil {
		return [2][]byte{}, err
	}
	defer wipeBytes(master)
	var k [2][]byte
	for j := range k {
		if k[j], err = hkdf.Key(sha512.New, master, salt, "XDN1/slot"+string(rune('0'+j)), 32); err != nil {
			return k, err
		}
	}
	return k, nil
}

func dnAD(salt []byte, slot int, n uint64) []byte {
	ad := cat([]byte("XDN1"), salt, []byte{byte(slot)}, make([]byte, 8))
	binary.BigEndian.PutUint64(ad[len(ad)-8:], n)
	return ad
}

func dnNonce(i uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n, i)
	return n
}

const dnMinChunks = 16 // kelas terkecil: 1 MiB per slot

// DeniableSize: ukuran file XDN1 untuk isi terbesar sebesar maxLen (kelas kontainer otomatis).
func DeniableSize(maxLen int64) int64 {
	return 32 + 2*int64(dnChunks(maxLen))*dnCt
}

// DeniableClass: kapasitas isi (byte) kelas kontainer yang dipakai untuk isi sebesar maxLen.
func DeniableClass(maxLen int64) int64 { return int64(dnChunks(maxLen))*dnChunk - 8 }

func dnChunks(maxLen int64) uint64 {
	n := uint64(dnMinChunks)
	for n*dnChunk < uint64(8+maxLen) {
		n *= 2
	}
	return n
}

// WriteDeniable menulis XDN1 dengan satu atau dua isi (password harus berbeda), kelas kontainer otomatis.
func WriteDeniable(w io.Writer, contents ...DeniableContent) error {
	return WriteDeniableCapacity(w, 0, contents...)
}

// WriteDeniableCapacity seperti WriteDeniable dengan kapasitas isi minimal capacity byte (0 = otomatis). Pilih
// kapasitas yang sama untuk semua file XDN1-mu supaya ukuran tidak menceritakan apa pun tentang isinya.
func WriteDeniableCapacity(w io.Writer, capacity int64, contents ...DeniableContent) error {
	if len(contents) < 1 || len(contents) > 2 {
		return errors.New("xueue: XDN1 butuh 1 atau 2 isi")
	}
	if len(contents) == 2 && string(contents[0].Password) == string(contents[1].Password) {
		return errors.New("xueue: dua isi XDN1 harus memakai password berbeda")
	}
	var maxLen int64
	for _, c := range contents {
		if len(c.Password) == 0 || c.Size < 0 {
			return errors.New("xueue: password kosong atau ukuran tidak sah")
		}
		maxLen = max(maxLen, c.Size)
	}
	if capacity < 0 {
		return errors.New("xueue: kapasitas tidak sah")
	}
	n := dnChunks(max(maxLen, capacity))
	salt := make([]byte, 32)
	var flip [1]byte
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(flip[:]); err != nil {
		return err
	}
	var bySlot [2]*DeniableContent
	for i := range contents {
		bySlot[(i+int(flip[0]&1))&1] = &contents[i]
	}
	if _, err := w.Write(salt); err != nil {
		return err
	}
	for j, c := range bySlot {
		if err := dnWriteSlot(w, salt, j, n, c); err != nil {
			return err
		}
	}
	return nil
}

func dnWriteSlot(w io.Writer, salt []byte, j int, n uint64, c *DeniableContent) error {
	buf := make([]byte, dnCt)
	if c == nil { // slot kosong: byte acak
		for i := uint64(0); i < n; i++ {
			if _, err := rand.Read(buf); err != nil {
				return err
			}
			if _, err := w.Write(buf); err != nil {
				return err
			}
		}
		return nil
	}
	keys, err := dnKeys(c.Password, salt)
	if err != nil {
		return err
	}
	defer wipeMany(keys[0], keys[1])
	g := aesGCMRaw(keys[j])
	ad := dnAD(salt, j, n)
	cr := &countReader{r: io.LimitReader(c.Data, c.Size)}
	src := io.MultiReader(cr, zeroReader{})
	pt := make([]byte, dnChunk)
	defer wipeBytes(pt)
	for i := uint64(0); i < n; i++ {
		off := 0
		if i == 0 {
			binary.BigEndian.PutUint64(pt, uint64(c.Size))
			off = 8
		}
		if _, err := io.ReadFull(src, pt[off:]); err != nil {
			return err
		}
		if _, err := w.Write(g.Seal(buf[:0], dnNonce(i), pt, ad)); err != nil {
			return err
		}
	}
	if cr.n != c.Size {
		return errors.New("xueue: data isi lebih pendek dari ukuran yang disebut")
	}
	return nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// DeniableReader membaca isi XDN1 yang terbuka.
type DeniableReader struct {
	r io.ReaderAt
	g interface {
		Open(dst, nonce, ct, ad []byte) ([]byte, error)
	}
	ad   []byte
	base int64
	n, i uint64
	left int64
	buf  []byte
	pend []byte
}

// Size: panjang isi yang terbuka.
func (d *DeniableReader) Size() int64 { return d.left + int64(len(d.pend)) }

// OpenDeniable membuka XDN1 dengan password. ErrWrongPassword bila password tidak membuka slot mana pun; jawaban
// ini sama persis untuk "password salah" dan "tidak ada isi kedua".
func OpenDeniable(r io.ReaderAt, size int64, password []byte) (*DeniableReader, error) {
	if size < 32+2*dnCt || (size-32)%(2*dnCt) != 0 {
		return nil, errStdFormat
	}
	n := uint64((size - 32) / (2 * dnCt))
	salt := make([]byte, 32)
	if _, err := r.ReadAt(salt, 0); err != nil {
		return nil, err
	}
	keys, err := dnKeys(password, salt)
	if err != nil {
		return nil, err
	}
	defer wipeMany(keys[0], keys[1])
	ct := make([]byte, dnCt)
	for j := 0; j < 2; j++ {
		base := 32 + int64(j)*int64(n)*dnCt
		if _, err := r.ReadAt(ct, base); err != nil {
			return nil, err
		}
		g := aesGCMRaw(keys[j])
		ad := dnAD(salt, j, n)
		pt, err := g.Open(nil, dnNonce(0), ct, ad)
		if err != nil {
			continue
		}
		ln := binary.BigEndian.Uint64(pt)
		if ln > n*dnChunk-8 {
			wipeBytes(pt)
			return nil, errStdFormat
		}
		first := pt[8:]
		if uint64(len(first)) > ln {
			if !allZero(first[ln:]) {
				return nil, ErrStreamAuth
			}
			first = first[:ln]
		}
		d := &DeniableReader{r: r, g: g, ad: ad, base: base, n: n, i: 1, left: int64(ln) - int64(len(first)),
			buf: ct, pend: first}
		return d, nil
	}
	return nil, ErrWrongPassword
}

func (d *DeniableReader) Read(p []byte) (int, error) {
	for len(d.pend) == 0 {
		if d.left == 0 {
			// sisa slot (padding) tetap diautentikasi dan harus nol, supaya perubahan di mana pun ketahuan
			for ; d.i < d.n; d.i++ {
				if _, err := d.r.ReadAt(d.buf, d.base+int64(d.i)*dnCt); err != nil {
					return 0, err
				}
				pt, err := d.g.Open(d.buf[:0], dnNonce(d.i), d.buf, d.ad)
				if err != nil {
					return 0, ErrStreamAuth
				}
				if !allZero(pt) {
					return 0, ErrStreamAuth
				}
			}
			clear(d.buf) // plaintext terakhir tidak tertinggal di buffer setelah selesai
			return 0, io.EOF
		}
		if d.i >= d.n {
			return 0, errStdFormat
		}
		if _, err := d.r.ReadAt(d.buf, d.base+int64(d.i)*dnCt); err != nil {
			return 0, err
		}
		pt, err := d.g.Open(d.buf[:0], dnNonce(d.i), d.buf, d.ad)
		if err != nil {
			return 0, ErrStreamAuth
		}
		d.i++
		if int64(len(pt)) > d.left {
			if !allZero(pt[d.left:]) {
				return 0, ErrStreamAuth
			}
			pt = pt[:d.left]
		}
		d.left -= int64(len(pt))
		d.pend = pt
	}
	n := copy(p, d.pend)
	d.pend = d.pend[n:]
	return n, nil
}

func allZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return acc == 0
}
