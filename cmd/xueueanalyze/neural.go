package main

// neuralgen: data untuk neural distinguisher gaya Gohr (CRYPTO 2019).
//
// Setiap sampel adalah pasangan keluaran dari dua masukan. Label 1: masukan kedua = masukan pertama XOR beda tetap.
// Label 0: masukan kedua acak. Jaringan saraf yang bisa menebak label lebih baik dari 50% pada data uji yang tidak
// pernah dilihat berarti cipher pada jumlah ronde itu masih bisa dibedakan dari acak.
//
//   speck : Speck32/64, kunci acak per sampel, beda teks asli (0x0040, 0x0000) seperti Gohr. Fitur: c0 | c1 | c0^c1 (96 bit)
//   ae2   : XUE-AE2 ronde-tereduksi, kunci acak per sampel, beda pada nonce (dipilih penyerang), keluaran =
//           32 byte keystream pertama. Fitur: k0 | k1 | k0^k1 (768 bit)
//   perm  : permutasi XUE-P tanpa kunci (model known-key), beda pada state masukan. Fitur: y0 | y0^y1 (1024 bit)
//
// Format berkas: tiap sampel = 1 byte label + fitur yang dipadatkan (bit 0 = bit tertinggi byte pertama).

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"os"

	"github.com/Xyra77/Xueue"
)

// ---------------------------------------------------------------- Speck32/64

func speckKeySchedule(key [4]uint16, rounds int) []uint16 {
	// key = (l2, l1, l0, k0) seperti vektor uji resmi Speck
	ks := make([]uint16, rounds)
	k := key[3]
	l := []uint16{key[2], key[1], key[0]}
	for i := 0; i < rounds; i++ {
		ks[i] = k
		if i == rounds-1 {
			break
		}
		li := (k + bits.RotateLeft16(l[i], -7)) ^ uint16(i)
		k = bits.RotateLeft16(k, 2) ^ li
		l = append(l, li)
	}
	return ks
}

func speckEnc(x, y uint16, ks []uint16) (uint16, uint16) {
	for _, k := range ks {
		x = (bits.RotateLeft16(x, -7) + y) ^ k
		y = bits.RotateLeft16(y, 2) ^ x
	}
	return x, y
}

func speckSelfTest() bool {
	// vektor uji Speck32/64: key 1918 1110 0908 0100, pt 6574 694c => ct a868 42f2
	ks := speckKeySchedule([4]uint16{0x1918, 0x1110, 0x0908, 0x0100}, 22)
	x, y := speckEnc(0x6574, 0x694c, ks)
	return x == 0xa868 && y == 0x42f2
}

// ---------------------------------------------------------------- generator

type bitWriter struct{ b []byte }

func (w *bitWriter) put(src []byte) { w.b = append(w.b, src...) }

func xorBytes(a, b []byte) []byte {
	o := make([]byte, len(a))
	for i := range a {
		o[i] = a[i] ^ b[i]
	}
	return o
}

// peel mengupas difusi ronde terakhir dari 32 byte keystream (lane 0 dan 1).
func peel(ks []byte) []byte {
	var st xueue.State
	buf := make([]byte, xueue.StateSize)
	copy(buf, ks)
	st.SetBytes(buf)
	st.InvDiffusion()
	b := st.Bytes()
	return append([]byte(nil), b[:32]...)
}

func cmdNeuralGen(target string, rounds, n int, diffBit int, seed uint64, out string) {
	cmdNeuralGen2(target, rounds, n, diffBit, -1, seed, out)
}

func cmdNeuralGen2(target string, rounds, n int, diffBit, diffBit2 int, seed uint64, out string) {
	if target == "speck" && !speckSelfTest() {
		fmt.Fprintln(os.Stderr, "Speck32/64 gagal vektor uji resmi")
		os.Exit(1)
	}
	rng := rand.New(rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24), 'n', 'g'}))
	rbytes := func(k int) []byte {
		b := make([]byte, k)
		for i := 0; i < k; i += 8 {
			binary.LittleEndian.PutUint64(b[i:], rng.Uint64())
		}
		return b
	}
	f, err := os.Create(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	defer w.Flush()
	featBits := 0
	for i := 0; i < n; i++ {
		label := byte(rng.IntN(2))
		var rec bitWriter
		rec.put([]byte{label})
		switch target {
		case "speck":
			ks := speckKeySchedule([4]uint16{uint16(rng.Uint32()), uint16(rng.Uint32()), uint16(rng.Uint32()), uint16(rng.Uint32())}, rounds)
			x0, y0 := uint16(rng.Uint32()), uint16(rng.Uint32())
			x1, y1 := x0^0x0040, y0
			if label == 0 {
				x1, y1 = uint16(rng.Uint32()), uint16(rng.Uint32())
			}
			a, b := speckEnc(x0, y0, ks)
			c, d := speckEnc(x1, y1, ks)
			var buf [12]byte
			binary.BigEndian.PutUint16(buf[0:], a)
			binary.BigEndian.PutUint16(buf[2:], b)
			binary.BigEndian.PutUint16(buf[4:], c)
			binary.BigEndian.PutUint16(buf[6:], d)
			binary.BigEndian.PutUint16(buf[8:], a^c)
			binary.BigEndian.PutUint16(buf[10:], b^d)
			rec.put(buf[:])
			featBits = 96
		case "ae2", "ae2inv":
			key := rbytes(32)
			n0 := rbytes(16)
			n1 := append([]byte(nil), n0...)
			n1[diffBit/8] ^= 1 << (diffBit % 8)
			if diffBit2 >= 0 {
				n1[diffBit2/8] ^= 1 << (diffBit2 % 8)
			}
			if label == 0 {
				n1 = rbytes(16)
			}
			a, err := xueue.NewAEAD2Rounds(key, rounds)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			zero := make([]byte, 32)
			k0 := a.Seal(nil, n0, zero, nil)[:32]
			k1 := a.Seal(nil, n1, zero, nil)[:32]
			if target == "ae2inv" { // kupas difusi ronde terakhir (tanpa kunci)
				k0, k1 = peel(k0), peel(k1)
			}
			rec.put(k0)
			rec.put(k1)
			rec.put(xorBytes(k0, k1))
			featBits = 768
		case "perm":
			in0 := rbytes(xueue.StateSize)
			in1 := append([]byte(nil), in0...)
			in1[diffBit/8] ^= 1 << (diffBit % 8)
			if label == 0 {
				in1 = rbytes(xueue.StateSize)
			}
			var s0, s1 xueue.State
			s0.SetBytes(in0)
			s1.SetBytes(in1)
			s0.Permute(rounds)
			s1.Permute(rounds)
			y0, y1 := s0.Bytes(), s1.Bytes()
			rec.put(y0[:])
			rec.put(xorBytes(y0[:], y1[:]))
			featBits = 1024
		default:
			fmt.Fprintln(os.Stderr, "target: speck | ae2 | ae2inv | perm")
			os.Exit(2)
		}
		w.Write(rec.b)
	}
	fmt.Printf("%s r=%d n=%d beda-bit=%d,%d seed=%d fitur=%d bit -> %s\n", target, rounds, n, diffBit, diffBit2, seed, featBits, out)
}
