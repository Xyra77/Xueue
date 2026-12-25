package xueue

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestBlake2bRFC7693(t *testing.T) {
	want := "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
	if got := hex.EncodeToString(blake2b(64, []byte("abc"))); got != want {
		t.Fatalf("BLAKE2b-512(abc) = %s", got)
	}
	// pemisahan masukan tidak boleh mengubah hasil; 128 byte tepat (batas blok) dan kosong
	msg := bytes.Repeat([]byte{7}, 300)
	if !bytes.Equal(blake2b(48, msg), blake2b(48, msg[:128], msg[128:129], nil, msg[129:])) {
		t.Fatal("BLAKE2b bergantung pada pemisahan masukan")
	}
	if hex.EncodeToString(blake2b(64, nil))[:16] != "786a02f742015903" {
		t.Fatal("BLAKE2b-512 kosong salah")
	}
}

func TestArgon2idRFC9106(t *testing.T) {
	// RFC 9106 bagian 5.3
	tag, err := Argon2id(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), bytes.Repeat([]byte{3}, 8),
		bytes.Repeat([]byte{4}, 12), Argon2Params{Time: 3, MemoryKiB: 32, Parallelism: 4}, 32)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(tag); got != "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659" {
		t.Fatalf("Argon2id RFC 9106: %s", got)
	}
}
