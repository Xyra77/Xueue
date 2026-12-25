package nol

import (
	"bytes"
	"io"
	"testing"
)

func streamKey(_ *testing.T) []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i * 5)
	}
	return k
}

func encBytes(t *testing.T, pt, ad []byte) []byte {
	var out bytes.Buffer
	w, err := NewStreamWriter(&out, streamKey(t), ad)
	if err != nil {
		panic(err)
	}
	// tulis dalam potongan ganjil supaya batas Write tidak sejajar dengan batas potongan
	for len(pt) > 0 {
		c := min(len(pt), 7777)
		w.Write(pt[:c])
		pt = pt[c:]
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func decBytes(ct, ad []byte) ([]byte, error) {
	r, err := NewStreamReader(bytes.NewReader(ct), streamKey(nil), ad)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

const chunk = 1 << streamLog2Chunk

func TestStreamRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, chunk - 1, chunk, chunk + 1, 2 * chunk, 3*chunk + 7} {
		pt := make([]byte, n)
		for i := range pt {
			pt[i] = byte(i*7 + n)
		}
		ct := encBytes(t, pt, []byte("ad"))
		chunks := (n + chunk - 1) / chunk // potongan penuh terakhir langsung ditandai terakhir
		if chunks == 0 {
			chunks = 1 // file kosong: satu potongan kosong
		}
		if want := StreamHeaderSize + n + chunks*TagSize; len(ct) != want {
			t.Fatalf("n=%d: panjang ct %d, harapan %d", n, len(ct), want)
		}
		got, err := decBytes(ct, []byte("ad"))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: round-trip gagal: %v", n, err)
		}
	}
}

func TestStreamRejectsTampering(t *testing.T) {
	pt := make([]byte, 3*chunk+100)
	for i := range pt {
		pt[i] = byte(i)
	}
	ct := encBytes(t, pt, nil)
	full := chunk + TagSize
	c0 := ct[StreamHeaderSize : StreamHeaderSize+full]
	c1 := ct[StreamHeaderSize+full : StreamHeaderSize+2*full]
	hdr := ct[:StreamHeaderSize]
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	cases := map[string][]byte{
		"bit dibalik di tengah":      func() []byte { x := bytes.Clone(ct); x[len(x)/2] ^= 1; return x }(),
		"bit dibalik di header":      func() []byte { x := bytes.Clone(ct); x[7] ^= 1; return x }(),
		"dipotong di batas potongan": ct[:StreamHeaderSize+2*full],
		"potongan terakhir dibuang":  ct[:StreamHeaderSize+3*full],
		"dipotong satu byte":         ct[:len(ct)-1],
		"potongan 0 dan 1 ditukar":   join(hdr, c1, c0, ct[StreamHeaderSize+2*full:]),
		"potongan 0 diulang":         join(hdr, c0, c0, ct[StreamHeaderSize+2*full:]),
		"ditambah potongan di akhir": join(ct, c1),
		"ditambah sampah di akhir":   join(ct, []byte{0}),
		"hanya header":               hdr,
		"kosong":                     nil,
	}
	for name, x := range cases {
		if _, err := decBytes(x, nil); err == nil {
			t.Errorf("%s: diterima, harusnya ditolak", name)
		}
	}
	if _, err := decBytes(ct, []byte("x")); err == nil {
		t.Error("AD salah: diterima, harusnya ditolak")
	}
	// file kosong yang potongan tunggalnya dibuang
	e := encBytes(t, nil, nil)
	if _, err := decBytes(e[:StreamHeaderSize], nil); err == nil {
		t.Error("file kosong tanpa potongan: diterima")
	}
}

func TestStreamNoncePrefixRandom(t *testing.T) {
	a := encBytes(t, []byte("sama"), nil)
	b := encBytes(t, []byte("sama"), nil)
	if bytes.Equal(a[5:StreamHeaderSize], b[5:StreamHeaderSize]) || bytes.Equal(a, b) {
		t.Fatal("dua enkripsi plaintext sama menghasilkan prefix nonce yang sama")
	}
}

// Masukan sembarang tidak boleh membuat dekriptor panic, dan tidak boleh lolos autentikasi
// kecuali benar-benar ciphertext sah yang dihasilkan encryptStream.
func FuzzDecryptStream(f *testing.F) {
	f.Add(encBytes(nil, []byte("halo"), nil))
	f.Add(encBytes(nil, make([]byte, chunk+3), nil))
	f.Add([]byte("NOL2"))
	f.Fuzz(func(t *testing.T, ct []byte) {
		pt, err := decBytes(ct, nil)
		if err == nil {
			// lolos: hasil enkripsi ulang dengan header yang sama harus identik
			a, _ := NewAEAD(streamKey(nil))
			re := append([]byte(nil), ct[:StreamHeaderSize]...)
			prefix := ct[5:StreamHeaderSize]
			c := 1 << ct[4]
			for i, off := uint32(0), 0; ; i++ {
				end := off + c
				last := end >= len(pt)
				if last {
					end = len(pt)
				}
				re = a.Seal(re, streamNonce(prefix, i, last), pt[off:end], ct[:StreamHeaderSize])
				if last {
					break
				}
				off = end
			}
			if !bytes.Equal(re, ct) {
				t.Fatalf("ciphertext diterima tapi bukan hasil enkripsi yang sah")
			}
		}
	})
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, io.ErrShortWrite
	}
	f.after--
	return len(p), nil
}

func TestStreamAPIEdges(t *testing.T) {
	key := streamKey(nil)
	// Read setelah EOF tetap EOF; Read setelah gagal tetap gagal (tidak melepas data lagi)
	ct := encBytes(t, make([]byte, 3*chunk), nil)
	r, _ := NewStreamReader(bytes.NewReader(ct), key, nil)
	io.ReadAll(r)
	if n, err := r.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("Read setelah EOF: %d %v", n, err)
	}
	bad := bytes.Clone(ct)
	bad[len(bad)-1] ^= 1
	r, _ = NewStreamReader(bytes.NewReader(bad), key, nil)
	if _, err := io.ReadAll(r); err != ErrStreamAuth {
		t.Fatalf("harus ErrStreamAuth, dapat %v", err)
	}
	if n, err := r.Read(make([]byte, 10)); n != 0 || err != ErrStreamAuth {
		t.Fatalf("Read setelah gagal: %d %v", n, err)
	}
	// Read dengan buffer kosong tidak boleh macet/ dianggap EOF
	r, _ = NewStreamReader(bytes.NewReader(encBytes(t, []byte("ab"), nil)), key, nil)
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil): %d %v", n, err)
	}
	if got, _ := io.ReadAll(r); string(got) != "ab" {
		t.Fatal("data hilang setelah Read(nil)")
	}
	// Writer: galat penulis di bawah diteruskan, Write setelah Close gagal, Close dua kali aman
	if _, err := NewStreamWriter(&failWriter{0}, key, nil); err == nil {
		t.Fatal("header gagal ditulis tapi tidak ada galat")
	}
	w, _ := NewStreamWriter(&failWriter{1}, key, nil)
	if _, err := w.Write(make([]byte, 2*chunk)); err == nil {
		t.Fatal("galat penulis tidak diteruskan")
	}
	if err := w.Close(); err == nil {
		t.Fatal("Close setelah galat harus galat")
	}
	var buf bytes.Buffer
	w, _ = NewStreamWriter(&buf, key, nil)
	w.Write([]byte("x"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal("Close kedua harus nil")
	}
	if _, err := w.Write([]byte("y")); err == nil {
		t.Fatal("Write setelah Close harus galat")
	}
	if _, err := NewStreamWriter(&buf, key[:5], nil); err == nil {
		t.Fatal("key 5 byte diterima")
	}
}

func TestXOFEdges(t *testing.T) {
	x := NewXOF()
	if n, err := x.Read(nil); n != 0 || err != nil {
		t.Fatal("Read(nil)")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Write setelah Read harus panic")
		}
	}()
	x.Write([]byte("a"))
}
