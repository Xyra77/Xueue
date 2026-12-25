package xueue

import (
	"encoding/hex"
	"testing"
)

func hx(b []byte) string { return hex.EncodeToString(b) }

// chFullGo menjalankan jadwal kunci handshake penuh dengan urutan yang sama seperti clientFull/serverFull.
func chFullGo(auth bool) (m1, m2, m3 []byte, c2s, s2c, rs keyPair) {
	var flags byte
	var p1 []byte
	m2n := 1120
	if auth {
		flags, p1, m2n = chFlagAuth, katBytes(1224, 79), 1120+1088
	}
	m1h := cat(chHeader(chTFull1, 3, flags), katBytes(2304, 72))
	m2h := cat(chHeader(chTFull2, 3, flags), katBytes(m2n, 75))
	h := newHS(cat([]byte("XCH1/full"), katBytes(1224, 71)))
	h.absorb(m1h)
	h.mix(katBytes(32, 73))
	h.mix(katBytes(32, 74))
	c1 := h.seal("m1", p1)
	h.absorb(m2h)
	h.mix(katBytes(32, 76))
	h.mix(katBytes(32, 77))
	if auth {
		h.mix(katBytes(32, 80))
		h.mix(katBytes(32, 81))
	}
	c2 := h.seal("m2", katBytes(16, 78))
	c2s, s2c, rs, m3 = h.finish()
	return cat(m1h, c1), cat(m2h, c2), m3, c2s, s2c, rs
}

func TestChannelKATFull(t *testing.T) {
	for _, k := range chFullKATs {
		m1, m2, m3, c2s, s2c, rs := chFullGo(k.auth)
		got := []string{hx(sum32(m1)), hx(sum32(m2)), hx(sum32(m3)), hx(c2s.x), hx(c2s.s), hx(s2c.x), hx(s2c.s), hx(rs.x), hx(rs.s)}
		want := []string{k.m1, k.m2, k.m3, k.c2sX, k.c2sS, k.s2cX, k.s2cS, k.rsX, k.rsS}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("auth=%v nilai %d: %s, referensi %s", k.auth, i, got[i], want[i])
			}
		}
		// sisi penerima: open dengan transkrip yang sama menghasilkan payload yang sama
		h := newHS(cat([]byte("XCH1/full"), katBytes(1224, 71)))
		hdr := 8 + 2304
		h.absorb(m1[:hdr])
		h.mix(katBytes(32, 73))
		h.mix(katBytes(32, 74))
		p, err := h.open("m1", m1[hdr:])
		if err != nil || (k.auth && hx(p) != hx(katBytes(1224, 79))) || (!k.auth && len(p) != 0) {
			t.Fatalf("open m1 gagal: %v", err)
		}
	}
}

func TestChannelKATResume(t *testing.T) {
	_, _, _, _, _, rs := chFullGo(false)
	sid := katBytes(16, 82)
	r1h := cat(chHeader(chTRes1, 3, 0), sid, katBytes(32, 83))
	r2h := cat(chHeader(chTRes2, 3, 0), katBytes(32, 84))
	h := newHS(cat([]byte("XCH1/resume"), sid))
	h.mixPair(rs.x, rs.s)
	h.absorb(r1h)
	c1 := h.seal("r1", []byte{0, 0, 0, 0, 0x07, 0x5b, 0xcd, 0x15}) // 123456789
	h.absorb(r2h)
	h.mix(katBytes(32, 85))
	c2 := h.seal("r2", []byte{0, 0, 0, 0, 0x3a, 0xde, 0x68, 0xb1}) // 987654321
	c2s, s2c, rs2, m3 := h.finish()
	k := chResumeKAT
	got := []string{hx(sum32(cat(r1h, c1))), hx(sum32(cat(r2h, c2))), hx(sum32(m3)), hx(c2s.x), hx(s2c.s), hx(rs2.x), hx(rs2.s)}
	want := []string{k.r1, k.r2, k.m3, k.c2sX, k.s2cS, k.rsX, k.rsS}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("resume nilai %d: %s, referensi %s", i, got[i], want[i])
		}
	}
}

func TestChannelKATRecords(t *testing.T) {
	for _, k := range chRecKATs {
		_, _, _, c2s, _, _ := chFullGo(false)
		tx := newChanDir(keyPair{append([]byte(nil), c2s.x...), append([]byte(nil), c2s.s...)}, k.level, false)
		rx := newChanDir(c2s, k.level, false)
		var out []byte
		for i := 0; i < 70; i++ {
			tx.pad = i%3 == 0
			body := katBytes(i*37%300, 90+i)
			start := len(out)
			out = tx.seal(out, byte(1+i%5), body)
			rec := append([]byte(nil), out[start:]...)
			typ, got, err := rx.open(rec[:2], rec[2:])
			if err != nil || typ != byte(1+i%5) || hx(got) != hx(body) {
				t.Fatalf("level %d record %d tidak terbuka: %v", k.level, i, err)
			}
		}
		if len(out) != k.total || hx(sum32(out)) != k.hash {
			t.Fatalf("level %d: %d byte %s, referensi %d %s", k.level, len(out), hx(sum32(out)), k.total, k.hash)
		}
	}
}

func TestChannelPivotWipes(t *testing.T) {
	_, _, _, c2s, _, _ := chFullGo(false)
	d := newChanDir(c2s, 5, false) // level 5: pivot setiap record
	var prev [4]uint64
	var old *aead2
	for i := 0; i < 5; i++ {
		d.step()
		if d.encX.k == prev {
			t.Fatal("kunci tidak berganti di level 5")
		}
		if old != nil && old.k != ([4]uint64{}) {
			t.Fatal("kunci record lama tidak dihapus")
		}
		prev, old = d.encX.k, d.encX
	}
	d.wipe()
	if d.kx.b != nil || old.k != ([4]uint64{}) {
		t.Fatal("wipe tidak menghapus kunci")
	}
}
