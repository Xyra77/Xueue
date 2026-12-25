package xueue_test

import (
	"bytes"
	"fmt"
	"io"

	"github.com/Xyra77/Xueue"
)

func ExampleSum384() {
	d := xueue.Sum384([]byte("abc"))
	fmt.Printf("%x\n", d)
	// Output: 8b8816d6975d6243fb1e5da687840382950f7296996f6e978e9e1b1d2631b197b632b80ab8971a63e0b6aa9598dcbe90
}

func ExampleNewAEAD() {
	key := bytes.Repeat([]byte{1}, xueue.KeySize)
	nonce := make([]byte, xueue.NonceSize) // hanya contoh: di praktik nonce harus unik per key
	a, _ := xueue.NewAEAD(key)
	ct := a.Seal(nil, nonce, []byte("halo"), []byte("ad"))
	pt, err := a.Open(nil, nonce, ct, []byte("ad"))
	fmt.Println(string(pt), err, len(ct))
	_, err = a.Open(nil, nonce, ct, []byte("AD"))
	fmt.Println(err)
	// Output:
	// halo <nil> 36
	// xueue: autentikasi gagal
}

func ExampleNewMAC() {
	key := bytes.Repeat([]byte{7}, xueue.KeySize)
	m, _ := xueue.NewMAC(key, 16)
	m.Write([]byte("pesan"))
	tag := m.Sum(nil)
	m.Reset()
	m.Write([]byte("pesan"))
	fmt.Println(len(tag), bytes.Equal(tag, m.Sum(nil)))
	// Output: 16 true
}

func ExampleXOF() {
	x := xueue.NewXOF()
	x.Write([]byte("seed"))
	a, b := make([]byte, 4), make([]byte, 4)
	x.Read(a) // dua Read berturutan = satu keluaran panjang yang sama
	x.Read(b)
	y := xueue.NewXOF()
	y.Write([]byte("seed"))
	all := make([]byte, 8)
	y.Read(all)
	fmt.Println(bytes.Equal(append(a, b...), all))
	// Output: true
}

func ExamplePrivateKey_Sign() {
	seed := bytes.Repeat([]byte{3}, xueue.SeedSize)
	sk, _ := xueue.NewPrivateKeyFromSeed(seed, 2) // 4 tanda tangan; di praktik pakai xueue.GenerateKey
	sig, _ := sk.Sign([]byte("pesan"))            // simpan state sk ke disk SEBELUM sig dilepas
	fmt.Println(xueue.Verify(sk.Public(), []byte("pesan"), sig), xueue.Verify(sk.Public(), []byte("lain"), sig), sk.Remaining())
	// Output: true false 3
}

func ExampleNewStreamWriter() {
	key := bytes.Repeat([]byte{9}, xueue.KeySize)
	opts := &xueue.StreamOptions{Level: 5, AD: [][]byte{[]byte("v3"), []byte("nama:elvan"), []byte("tujuan:arsip")}}
	var buf bytes.Buffer
	w, _ := xueue.NewStreamWriter(&buf, key, opts)
	w.Write([]byte("data besar apa pun, dikerjakan paralel"))
	w.Close()
	r, _ := xueue.NewStreamReader(&buf, key, opts)
	pt, err := io.ReadAll(r)
	fmt.Println(string(pt), err, r.Level())
	// Output: data besar apa pun, dikerjakan paralel <nil> 5
}
