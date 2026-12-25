package xueue

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// PoC rantai A: penyerang on-path (1) membuang m3 resume -> server tertahan di rahasia lama A
// dengan versi tertunda B, lalu (2) memutar ulang r1 lama (masih sah di bawah A) -> server
// menimpa B dengan C. Klien yang memegang B tidak pernah bisa resume lagi.
func TestPoCChainResumeReplayKillsSession(t *testing.T) {
	e := newChEnv(t, ChannelConfig{ResumeTimeout: 4 * time.Second})
	p := newProxy(t, e.adr)
	p.set(func(b *proxyBehav) {
		b.dropSecond = func(i int) bool {
			if i == 1 {
				p.refuse.Store(true) // tahan klien sebentar agar replay masuk duluan
				return true
			}
			return false
		}
	})
	c, s := dialPair(t, e, p, ChannelConfig{ResumeTimeout: 4 * time.Second})
	c.Write([]byte("satu"))
	io.ReadFull(s, make([]byte, 4))
	p.killAll()
	go c.Write([]byte("dua"))
	var r1 []byte
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		p.mu.Lock()
		if len(p.first) >= 2 {
			r1 = p.first[1]
		}
		p.mu.Unlock()
		if r1 != nil {
			break
		}
	}
	if r1 == nil {
		t.Fatal("resume tidak tertangkap")
	}
	time.Sleep(300 * time.Millisecond) // server menunggu m3 yang dibuang
	p.killAll()
	time.Sleep(300 * time.Millisecond)
	raw, err := net.Dial("tcp", e.adr)
	if err != nil {
		t.Fatal(err)
	}
	raw.Write(r1)
	raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := raw.Read(make([]byte, 200))
	raw.Close()
	t.Logf("server menjawab replay r1 lama: %d byte", n)
	time.Sleep(200 * time.Millisecond)
	p.refuse.Store(false)
	got := make(chan error, 1)
	go func() {
		b := make([]byte, 3)
		_, err := io.ReadFull(s, b)
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("CELAH: sesi mati setelah replay: %v (jawaban replay %d byte)", err, n)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("CELAH: sesi tidak pernah pulih setelah replay (jawaban replay %d byte)", n)
	}
	if n != 0 {
		t.Fatalf("CELAH: server menerima r1 yang sudah pernah dipakai (%d byte)", n)
	}
	closeBoth(t, c, s)
}

// holdConn menahan tulisan kedua (m3) sampai release ditutup.
type holdConn struct {
	net.Conn
	n       int
	release chan struct{}
}

func (h *holdConn) Write(b []byte) (int, error) {
	h.n++
	if h.n == 2 {
		<-h.release
	}
	return h.Conn.Write(b)
}

// PoC rantai B: batas MaxSessions dicek saat m1 tiba, tapi sesi baru dicatat setelah m3.
// Penyerang membuka banyak handshake sekaligus, menahan semua m3, lalu melepaskannya bersamaan:
// semuanya lolos cek "penuh" => batas sesi jebol (tiap sesi memegang memori terkunci + goroutine
// sampai ResumeTimeout, default 60 detik, walau koneksinya diputus).
func TestPoCChainSessionCapBypass(t *testing.T) {
	const max, n = 8, 40
	e := newChEnv(t, ChannelConfig{MaxSessions: max})
	go func() {
		for {
			if _, err := e.ln.Accept(); err != nil {
				return
			}
		}
	}()
	release := make(chan struct{})
	var ok, fail int32
	done := make(chan bool, n)
	for i := 0; i < n; i++ {
		go func() {
			ch, err := DialChannelFunc(func() (net.Conn, error) {
				c, err := net.Dial("tcp", e.adr)
				if err != nil {
					return nil, err
				}
				return &holdConn{Conn: c, release: release}, nil
			}, cliCfg(ChannelConfig{}))
			if err == nil {
				defer ch.Close()
			}
			done <- err == nil
		}()
	}
	time.Sleep(1500 * time.Millisecond) // semua m2 sudah diterima, m3 ditahan
	close(release)
	for i := 0; i < n; i++ {
		if <-done {
			ok++
		} else {
			fail++
		}
	}
	e.ln.mu.Lock()
	live := len(e.ln.sessions)
	e.ln.mu.Unlock()
	t.Logf("sesi berhasil %d, ditolak %d, sesi tercatat server %d (batas %d)", ok, fail, live, max)
	if live > max || ok > max {
		t.Fatalf("CELAH: batas sesi jebol: %d sesi > %d", live, max)
	}
}

// PoC rantai C: file XUE3 jahat meminta Argon2id 1 GiB x 255 putaran. Batas memori lolos (1 GiB),
// tapi jumlah putaran tidak dibatasi => `xueue dec` / layanan dekripsi otomatis sibuk ~5 menit per file.
func TestPoCChainArgonCostDoS(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewStdPasswordWriter(&buf, []byte("pw"), Argon2Params{Time: 1, MemoryKiB: 64, Parallelism: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("isi"))
	w.Close()
	f := buf.Bytes()
	f[8], f[9], f[10] = 255, 1, 20 // 255 putaran, 1 GiB
	start := time.Now()
	res := make(chan error, 1)
	go func() {
		_, err := NewStdPasswordReader(bytes.NewReader(f), []byte("pw"), 0, nil)
		res <- err
	}()
	select {
	case err := <-res:
		t.Logf("ditolak dalam %v: %v", time.Since(start), err)
		if err != ErrPasswordCost {
			t.Fatalf("harus ErrPasswordCost, dapat %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CELAH: pembaca masih menghitung Argon2id setelah 3 detik (biaya tak terbatas)")
	}
}
