// Paket xueue: Xueue, keluarga primitif simetris eksperimental yang dirancang dari nol:
// permutasi 512-bit, hash sponge (XUE-H), AEAD duplex (XUE-AE), dan tanda tangan
// hash-based (XUE-SIG) di atasnya.
//
// EKSPERIMENTAL. Belum direview pihak lain. Jangan dipakai buat melindungi data nyata.
//
// Kode ini murni Go: hanya pustaka standar, tanpa cgo, tanpa assembly, tanpa unsafe.
// Waktu eksekusi tidak bergantung pada nilai rahasia: seluruh S-box dihitung bitsliced
// (operasi boolean), tidak ada indeks tabel atau percabangan yang bergantung data rahasia.
package xueue

import "encoding/binary"

const (
	Rounds    = 24 // jumlah ronde default
	Rate      = 16 // rate sponge, dalam byte
	StateSize = 64 // lebar permutasi, dalam byte
	MaxRounds = 64 // batas jumlah ronde (jumlah konstanta ronde yang tersedia)
)

// State adalah state permutasi 512 bit: 4 lane x 128 bit.
// Lane i disimpan sebagai s[2i] (64 bit bawah) dan s[2i+1] (64 bit atas); byte little-endian.
// Lane 0 adalah rate sponge; lane 1..3 adalah capacity (384 bit).
type State [8]uint64

// rotr128 memutar nilai 128 bit (hi:lo) ke kanan sejauh s bit (0 <= s < 128).
// s selalu konstanta publik, jadi percabangannya tidak membocorkan rahasia.
func rotr128(hi, lo uint64, s uint) (uint64, uint64) {
	if s >= 64 {
		hi, lo = lo, hi
		s -= 64
	}
	if s == 0 {
		return hi, lo
	}
	return hi>>s | lo<<(64-s), lo>>s | hi<<(64-s)
}

// linInv membalik lin. Tiap lane dikali sirkulan q(w) = 1 + sum w^s yang berbobot ganjil, sehingga
// q^128 = 1 di GF(2)[w]/(w^128+1) dan q^-1 = q^127 = prod_{k=0..6} q(w^(2^k)) (Frobenius).
func linInv(s *State) {
	for i := 0; i < 4; i++ {
		hi, lo := s[2*i+1], s[2*i]
		for k := uint(0); k < 7; k++ {
			th, tl := hi, lo
			for _, sh := range shifts[i] {
				h, l := rotr128(hi, lo, (sh<<k)&127)
				th ^= h
				tl ^= l
			}
			hi, lo = th, tl
		}
		s[2*i+1], s[2*i] = hi, lo
	}
}

// InvDiffusion membalik langkah difusi per lane (langkah terakhir setiap ronde). Lane saling bebas, jadi lane yang
// tidak diketahui boleh diisi nol tanpa memengaruhi lane lain. Untuk kriptanalisis: penyerang XUE-AE2 bisa
// "mengupas" difusi ronde terakhir dari keystream (lane 0-1) tanpa mengetahui kunci.
func (s *State) InvDiffusion() { linInv(s) }

// Permute menerapkan XUE-P sebanyak rounds ronde. Tiap ronde:
// lane 3 ^= RC[r]; S-box 4-bit pada tiap kolom; difusi per lane.
func (s *State) Permute(rounds int) {
	if rounds < 0 || rounds > MaxRounds {
		panic("xueue: jumlah ronde di luar 0..64")
	}
	permute(s, rounds) // jalur cepat hasil generator; identik dengan Round berulang (TestPermuteFastMatchesRound)
}

// Round menerapkan satu ronde ke-r (dihitung dari 0). Dipakai analisis; pemakaian biasa cukup Permute.
func (s *State) Round(r int) {
	s[6] ^= rc[r][0]
	s[7] ^= rc[r][1]
	s[0], s[2], s[4], s[6] = sub(s[0], s[2], s[4], s[6])
	s[1], s[3], s[5], s[7] = sub(s[1], s[3], s[5], s[7])
	lin(s)
}

// PermuteInv membalik Permute dengan jumlah ronde yang sama.
func (s *State) PermuteInv(rounds int) {
	if rounds < 0 || rounds > MaxRounds {
		panic("xueue: jumlah ronde di luar 0..64")
	}
	for r := rounds - 1; r >= 0; r-- {
		linInv(s)
		s[0], s[2], s[4], s[6] = subInv(s[0], s[2], s[4], s[6])
		s[1], s[3], s[5], s[7] = subInv(s[1], s[3], s[5], s[7])
		s[6] ^= rc[r][0]
		s[7] ^= rc[r][1]
	}
}

// SBoxTable mengembalikan tabel S-box 4-bit (untuk alat analisis).
func SBoxTable() [16]uint8 { return sboxTable }

// Shifts mengembalikan rotasi difusi tiap lane (salinan; untuk alat analisis).
func Shifts() [4][4]uint { return shifts }

// SetBytes mengisi state dari 64 byte (lane 0 dulu, tiap lane little-endian).
func (s *State) SetBytes(b []byte) {
	if len(b) != StateSize {
		panic("xueue: SetBytes butuh 64 byte")
	}
	for i := range s {
		s[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
}

// Bytes mengembalikan state sebagai 64 byte.
func (s *State) Bytes() (b [StateSize]byte) {
	for i := range s {
		binary.LittleEndian.PutUint64(b[8*i:], s[i])
	}
	return
}

// xorRate meng-XOR satu blok 16 byte ke lane 0 (rate).
func (s *State) xorRate(b []byte) {
	s[0] ^= binary.LittleEndian.Uint64(b[0:8])
	s[1] ^= binary.LittleEndian.Uint64(b[8:16])
}

// rateBytes menulis lane 0 ke 16 byte.
func (s *State) rateBytes(b []byte) {
	binary.LittleEndian.PutUint64(b[0:8], s[0])
	binary.LittleEndian.PutUint64(b[8:16], s[1])
}

func (s *State) wipe() { *s = State{} }

func checkRounds(rounds int) error {
	if rounds < 1 || rounds > MaxRounds {
		return errRounds
	}
	return nil
}
