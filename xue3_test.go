package xueue

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestArgon2idVsReference(t *testing.T) {
	for _, k := range argonKATs {
		tag, err := Argon2id(katBytes(k.pw, k.seed), katBytes(k.salt, k.seed+1), nil, nil,
			Argon2Params{Time: uint32(k.t), MemoryKiB: uint32(k.m), Parallelism: uint8(k.p)}, k.n)
		if err != nil || hex.EncodeToString(tag) != k.tag {
			t.Fatalf("Argon2id t=%d m=%d p=%d n=%d: %x (%v), argon2-cffi %s", k.t, k.m, k.p, k.n, tag, err, k.tag)
		}
	}
}

func stdEncKAT(t *testing.T, level, log2c, flags int, data []byte, ad [][]byte, master, salt []byte, a Argon2Params) []byte {
	o := (&StdOptions{Level: level, Log2Chunk: log2c, Pad: flags&stdFPad != 0, XueLayer: flags&stdFXue != 0, AD: ad}).get()
	var buf bytes.Buffer
	w, err := newStdWriter(&buf, master, salt, o, byte(flags&stdFPw), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data[:len(data)/3])
	w.Write(data[len(data)/3:])
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStdKAT(t *testing.T) {
	master, salt := katBytes(32, 201), katBytes(32, 202)
	for _, k := range stdKATs {
		var ad [][]byte
		if k.ad {
			ad = [][]byte{[]byte("a"), []byte("bc")}
		}
		data := katBytes(k.n, 203)
		blob := stdEncKAT(t, k.level, k.log2c, k.flags, data, ad, master, salt, Argon2Params{})
		h := sha256.Sum256(blob)
		if len(blob) != k.total || hex.EncodeToString(h[:]) != k.sha {
			t.Fatalf("level %d flags %d n %d: %d byte %x, referensi %d %s", k.level, k.flags, k.n, len(blob), h, k.total, k.sha)
		}
		r, err := NewStdReader(bytes.NewReader(blob), master, &StdOptions{AD: ad})
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("dekripsi KAT gagal: %v", err)
		}
	}
	pw := []byte("kata sandi uji")
	a := Argon2Params{Time: 2, MemoryKiB: 64, Parallelism: 2}
	m, _ := Argon2id(pw, salt, nil, nil, a, 32)
	blob := stdEncKAT(t, 3, 10, stdFPw, katBytes(777, 203), nil, m, salt, a)
	h := sha256.Sum256(blob)
	if len(blob) != stdPwKAT.total || hex.EncodeToString(h[:]) != stdPwKAT.sha {
		t.Fatal("KAT password XUE3 tidak cocok dengan referensi")
	}
	r, err := NewStdPasswordReader(bytes.NewReader(blob), pw, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r); !bytes.Equal(got, katBytes(777, 203)) {
		t.Fatal("dekripsi password gagal")
	}
	if _, err := NewStdPasswordReader(bytes.NewReader(blob), []byte("salah"), 0, nil); err != ErrWrongPassword {
		t.Fatal("password salah:", err)
	}
	if _, err := NewStdPasswordReader(bytes.NewReader(blob), pw, 32, nil); err != ErrPasswordCost {
		t.Fatal("batas memori Argon2id tidak ditegakkan:", err)
	}
}

func stdRoundTrip(t *testing.T, data []byte, o *StdOptions) []byte {
	key := katBytes(32, 5)
	var buf bytes.Buffer
	w, err := NewStdWriter(&buf, key, o)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := NewStdReader(bytes.NewReader(buf.Bytes()), key, o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip gagal: %v", err)
	}
	return buf.Bytes()
}

func TestStdAttacks(t *testing.T) {
	key := katBytes(32, 5)
	data := katBytes(300000, 6)
	for _, o := range []*StdOptions{{}, {Level: 6, XueLayer: true, Log2Chunk: 12}, {Pad: true, Log2Chunk: 11}} {
		blob := stdRoundTrip(t, data, o)
		open := func(b []byte, oo *StdOptions) error {
			r, err := NewStdReader(bytes.NewReader(b), key, oo)
			if err != nil {
				return err
			}
			_, err = io.ReadAll(r)
			return err
		}
		for _, pos := range []int{0, 5, 20, 60, 79, 80, 200, len(blob) / 2, len(blob) - 1} {
			bad := append([]byte(nil), blob...)
			bad[pos] ^= 0x10
			if open(bad, o) == nil {
				t.Fatalf("bit dibalik di %d tidak terdeteksi", pos)
			}
		}
		c := 1 << o.get().Log2Chunk
		ovh := 16
		if o.XueLayer {
			ovh += 32
		}
		if open(blob[:len(blob)-(c+ovh)], o) == nil { // potongan terakhir dibuang
			t.Fatal("pemotongan tidak terdeteksi")
		}
		swap := append([]byte(nil), blob...)
		a, b := 80, 80+c+ovh
		copy(swap[a:], blob[b:b+c+ovh])
		copy(swap[b:], blob[a:a+c+ovh])
		if open(swap, o) == nil {
			t.Fatal("penukaran potongan tidak terdeteksi")
		}
		if open(blob, &StdOptions{AD: [][]byte{[]byte("lain")}}) == nil {
			t.Fatal("AD berbeda diterima")
		}
		if _, err := NewStdReader(bytes.NewReader(blob), katBytes(32, 9), o); err != ErrWrongKey {
			t.Fatal("kunci salah:", err)
		}
	}
	// level minimum dan lapisan XUE benar-benar dipakai (ukuran bertambah 32 byte per potongan)
	b1 := stdRoundTrip(t, data, &StdOptions{Level: 2})
	if _, err := NewStdReader(bytes.NewReader(b1), key, &StdOptions{MinLevel: 4}); !errors.Is(err, ErrLevelTooLow) {
		t.Fatal("MinLevel:", err)
	}
	b2 := stdRoundTrip(t, data, &StdOptions{XueLayer: true})
	if len(b2)-len(b1) != 32*(len(data)/(1<<16-4)+1) {
		t.Fatal("lapisan XUE-AE2 tidak terpasang")
	}
	// ukuran tersamarkan dengan padding: dua ukuran berdekatan menghasilkan file sama besar
	p1 := stdRoundTrip(t, katBytes(100000, 1), &StdOptions{Pad: true})
	p2 := stdRoundTrip(t, katBytes(100300, 1), &StdOptions{Pad: true}) // ember Padmé yang sama (lebar 2048 byte di ukuran ini)
	if len(p1) != len(p2) {
		t.Fatal("padding tidak menyamarkan ukuran")
	}
	for _, n := range []int{0, 1, 65531, 65532, 65533, 131064} { // sekitar batas potongan
		stdRoundTrip(t, katBytes(n, 3), nil)
		stdRoundTrip(t, katBytes(n, 3), &StdOptions{Pad: true, XueLayer: true})
	}
}

func TestStdRecipients(t *testing.T) {
	a, _ := GenerateRecipientKey()
	b, _ := GenerateRecipientKey()
	c, _ := GenerateRecipientKey()
	data := katBytes(70000, 8)
	var buf bytes.Buffer
	w, err := NewStdRecipientWriter(&buf, []*RecipientPublicKey{a.Public(), b.Public()}, &StdOptions{XueLayer: true, AD: [][]byte{[]byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	if DetectFormat(buf.Bytes()[:4]) != FormatXRC3 {
		t.Fatal("format XRC3 tidak dikenali")
	}
	for _, k := range []*RecipientPrivateKey{a, b} {
		r, err := NewStdRecipientReader(bytes.NewReader(buf.Bytes()), k, &StdOptions{AD: [][]byte{[]byte("x")}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, data) {
			t.Fatal("penerima gagal membuka:", err)
		}
	}
	if _, err := NewStdRecipientReader(bytes.NewReader(buf.Bytes()), c, nil); err != ErrNotRecipient {
		t.Fatal("bukan penerima:", err)
	}
	bad := append([]byte(nil), buf.Bytes()...)
	bad[8+1120+5] ^= 1 // ubah bungkus stanza pertama: penerima pertama gagal, header (AD) juga berubah untuk yang kedua
	if _, err := NewStdRecipientReader(bytes.NewReader(bad), a, nil); err == nil {
		t.Fatal("stanza dimanipulasi diterima")
	}
	r, err := NewStdRecipientReader(bytes.NewReader(bad), b, &StdOptions{AD: [][]byte{[]byte("x")}})
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if err == nil {
		t.Fatal("header yang diubah tidak terdeteksi oleh penerima lain")
	}
}

func FuzzStdOpen(f *testing.F) {
	key := katBytes(32, 5)
	var buf bytes.Buffer
	w, _ := NewStdWriter(&buf, key, &StdOptions{Log2Chunk: 10, Pad: true})
	w.Write(katBytes(3000, 1))
	w.Close()
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := NewStdReader(bytes.NewReader(b), key, nil)
		if err != nil {
			return
		}
		io.ReadAll(r)
	})
}

func BenchmarkArgon2idDefault(b *testing.B) {
	for i := 0; i < b.N; i++ {
		Argon2id([]byte("password"), make([]byte, 16), nil, nil, DefaultArgon2Params, 32)
	}
}

func BenchmarkStdL3(b *testing.B) {
	key := katBytes(32, 1)
	data := make([]byte, 8<<20)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		w, _ := NewStdWriter(io.Discard, key, nil)
		w.Write(data)
		w.Close()
	}
}

func BenchmarkStdL3Xue(b *testing.B) {
	key := katBytes(32, 1)
	data := make([]byte, 8<<20)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		w, _ := NewStdWriter(io.Discard, key, &StdOptions{XueLayer: true})
		w.Write(data)
		w.Close()
	}
}
