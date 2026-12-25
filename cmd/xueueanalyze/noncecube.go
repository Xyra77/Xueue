package main

// noncecube: serangan kubus dengan nonce pilihan pada keystream PERTAMA XUE-AE dan XUE-AE2 ronde-tereduksi.
//
// Penyerang memilih nonce. Kubus = d bit pertama nonce dijalankan atas 2^d nilai (bit lain tetap), key
// tetap dan tidak diketahui, plaintext nol (ciphertext = keystream). Keystream di-XOR-kan atas seluruh
// kubus. Untuk fungsi acak, tiap bit hasilnya acak; diulang untuk K key acak, bit yang selalu nol (untuk
// semua key) muncul sekitar N/2^K karena kebetulan. Jauh di atas itu = distinguisher di ronde tersebut.
// XUE-AE2 mengeluarkan 256 bit per blok (XUE-AE 128 bit), jadi perbandingan yang adil adalah persentase.

import (
	"crypto/cipher"
	"fmt"
	"time"

	"github.com/Xyra77/Xueue"
)

func cmdNonceCube(d, keys int, rounds []int) {
	hdr(fmt.Sprintf("serangan kubus nonce pilihan pada keystream pertama: kubus 2^%d nonce, %d key acak", d, keys))
	fmt.Printf(" %-8s | %-38s | %-38s\n", "ronde", "XUE-AE (128 bit keluaran)", "XUE-AE2 (256 bit keluaran)")
	type ciph struct {
		name string
		mk   func(key []byte, r int) cipher.AEAD
		out  int
	}
	cs := []ciph{
		{"XUE-AE", func(k []byte, r int) cipher.AEAD { a, _ := xueue.NewAEADRounds(k, r); return a }, 16},
		{"XUE-AE2", func(k []byte, r int) cipher.AEAD { a, _ := xueue.NewAEAD2Rounds(k, r); return a }, 32},
	}
	rng := &rng{x: 777}
	for _, r := range rounds {
		fmt.Printf(" r=%-6d", r)
		for _, c := range cs {
			t0 := time.Now()
			always := make([]byte, c.out)
			for i := range always {
				always[i] = 0xff
			}
			for k := 0; k < keys; k++ {
				key := make([]byte, 32)
				for i := range key {
					key[i] = byte(rng.next())
				}
				base := make([]byte, 16)
				for i := range base {
					base[i] = byte(rng.next())
				}
				a := c.mk(key, r)
				pt := make([]byte, c.out)
				dst := make([]byte, 0, c.out+xueue.TagSize)
				acc := make([]byte, c.out)
				nonce := make([]byte, 16)
				for v := 0; v < 1<<d; v++ {
					copy(nonce, base)
					for b := 0; b < d; b++ { // bit kubus: d bit pertama nonce
						if v>>b&1 == 1 {
							nonce[b>>3] |= 1 << (b & 7)
						} else {
							nonce[b>>3] &^= 1 << (b & 7)
						}
					}
					ks := a.Seal(dst[:0], nonce, pt, nil)
					for i := range acc {
						acc[i] ^= ks[i]
					}
				}
				for i := range always {
					always[i] &^= acc[i] // bit tetap 1 di 'always' = jumlah XOR nol untuk semua key sejauh ini
				}
			}
			n := 0
			for _, x := range always {
				for ; x != 0; x &= x - 1 {
					n++
				}
			}
			bitsOut := 8 * c.out
			verdict := "seperti acak"
			if float64(n) > 4*float64(bitsOut)/float64(int(1)<<keys)+8 {
				verdict = "DISTINGUISHER"
			}
			fmt.Printf(" | %3d/%3d nol (%5.1f%%, acak ~%4.1f%%) %-13s", n, bitsOut, 100*float64(n)/float64(bitsOut), 100/float64(int(1)<<keys), verdict)
			_ = t0
		}
		fmt.Println()
	}
}
