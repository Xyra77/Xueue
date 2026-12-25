package nol_test

import (
	"bytes"
	"fmt"
	"io"

	"github.com/Xyra77/Xueue/nol"
)

func ExampleSum384() {
	d := nol.Sum384([]byte("abc"))
	fmt.Printf("%x\n", d)
	// Output: b67bfdb92efb8258849116eb08a2992c39b09307438191d31fdf96f5ec97a6445be519ab15caddabec3c2b13982626b6
}

func ExampleNewAEAD() {
	key := bytes.Repeat([]byte{1}, nol.KeySize)
	nonce := make([]byte, nol.NonceSize) // hanya contoh: di praktik nonce harus unik per key
	a, _ := nol.NewAEAD(key)
	ct := a.Seal(nil, nonce, []byte("halo"), []byte("ad"))
	pt, err := a.Open(nil, nonce, ct, []byte("ad"))
	fmt.Println(string(pt), err, len(ct))
	_, err = a.Open(nil, nonce, ct, []byte("AD"))
	fmt.Println(err)
	// Output:
	// halo <nil> 36
	// nol: autentikasi gagal
}

func ExampleNewMAC() {
	key := bytes.Repeat([]byte{7}, nol.KeySize)
	m, _ := nol.NewMAC(key, 16)
	m.Write([]byte("pesan"))
	tag := m.Sum(nil)
	m.Reset()
	m.Write([]byte("pesan"))
	fmt.Println(len(tag), bytes.Equal(tag, m.Sum(nil)))
	// Output: 16 true
}

func ExampleXOF() {
	x := nol.NewXOF()
	x.Write([]byte("seed"))
	a, b := make([]byte, 4), make([]byte, 4)
	x.Read(a) // dua Read berturutan = satu keluaran panjang yang sama
	x.Read(b)
	y := nol.NewXOF()
	y.Write([]byte("seed"))
	all := make([]byte, 8)
	y.Read(all)
	fmt.Println(bytes.Equal(append(a, b...), all))
	// Output: true
}

func ExampleNewStreamWriter() {
	key := bytes.Repeat([]byte{9}, nol.KeySize)
	var buf bytes.Buffer
	w, _ := nol.NewStreamWriter(&buf, key, []byte("v2"))
	w.Write([]byte("data besar apa pun, diproses per chunk 64 KiB"))
	w.Close() // wajib: menulis chunk terakhir
	r, _ := nol.NewStreamReader(&buf, key, []byte("v2"))
	pt, err := io.ReadAll(r)
	fmt.Println(string(pt), err)
	// Output: data besar apa pun, diproses per chunk 64 KiB <nil>
}

func ExamplePrivateKey_Sign() {
	seed := bytes.Repeat([]byte{3}, nol.SeedSize)
	sk, _ := nol.NewPrivateKeyFromSeed(seed, 2) // 4 tanda tangan; di praktik pakai nol.GenerateKey
	sig, _ := sk.Sign([]byte("pesan"))          // simpan state sk ke disk SEBELUM sig dilepas
	fmt.Println(nol.Verify(sk.Public(), []byte("pesan"), sig), nol.Verify(sk.Public(), []byte("lain"), sig), sk.Remaining())
	// Output: true false 3
}

func ExampleNewStreamWriter3() {
	key := bytes.Repeat([]byte{9}, nol.KeySize)
	opts := &nol.StreamOptions{Level: 5, AD: [][]byte{[]byte("v3"), []byte("nama:elvan"), []byte("tujuan:arsip")}}
	var buf bytes.Buffer
	w, _ := nol.NewStreamWriter3(&buf, key, opts)
	w.Write([]byte("data besar apa pun, dikerjakan paralel"))
	w.Close()
	r, _ := nol.NewStreamReader3(&buf, key, opts)
	pt, err := io.ReadAll(r)
	fmt.Println(string(pt), err, r.Level())
	// Output: data besar apa pun, dikerjakan paralel <nil> 5
}
