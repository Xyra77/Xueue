package xueue

import (
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

// Server penuh: sesi yang sedang terputus digusur, klien baru tetap bisa masuk. Sesi yang lebih dulu
// terputus yang digusur (dua proxy terpisah supaya urutan putusnya pasti).
func TestChannelEvictsDetached(t *testing.T) {
	e := newChEnv(t, ChannelConfig{MaxSessions: 2})
	p1, p2 := newProxy(t, e.adr), newProxy(t, e.adr)
	_, s1 := dialPair(t, e, p1, ChannelConfig{})
	_, s2 := dialPair(t, e, p2, ChannelConfig{})
	p1.refuse.Store(true)
	p1.killAll() // s1 terputus lebih dulu
	time.Sleep(150 * time.Millisecond)
	p2.refuse.Store(true)
	p2.killAll()
	time.Sleep(150 * time.Millisecond)
	acc := e.acceptAsync()
	c3, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{}))
	if err != nil {
		t.Fatal("klien baru ditolak padahal ada sesi terputus:", err)
	}
	defer c3.Close()
	<-acc
	if e.ln.Evicted() != 1 {
		t.Fatal("tergusur:", e.ln.Evicted())
	}
	got := make(chan error, 1)
	go func() {
		_, err := s1.Read(make([]byte, 1))
		got <- err
	}()
	select {
	case err := <-got:
		if err != ErrSessionEvicted {
			t.Fatal("sesi tertua harus digusur:", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sesi tertua tidak digusur")
	}
	e.ln.mu.Lock()
	_, alive := e.ln.sessions[s2.sid]
	e.ln.mu.Unlock()
	if !alive {
		t.Fatal("sesi yang lebih baru ikut tergusur")
	}
}

// Satu IP yang membuka banyak koneksi diam (slowloris) dibatasi; IP lain tidak ikut terhambat.
func TestChannelPerIPHandshakeLimit(t *testing.T) {
	e := newChEnv(t, ChannelConfig{MaxHandshakesIP: 4})
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	refused := 0
	for i := 0; i < 12; i++ {
		c, err := net.Dial("tcp", e.adr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		time.Sleep(10 * time.Millisecond)
	}
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			refused++
		}
	}
	if refused != 8 {
		t.Fatalf("ditolak %d dari 12, harus 8", refused)
	}
	// koneksi sah dari IP lain tetap masuk
	if ips := loopbackIPs(); len(ips) > 1 {
		acc := e.acceptAsync()
		c, err := DialChannelFunc(func() (net.Conn, error) {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ips[1])}}
			return d.Dial("tcp", e.adr)
		}, cliCfg(ChannelConfig{}))
		if err != nil {
			t.Fatal("IP lain ikut ditolak:", err)
		}
		c.Close()
		<-acc
	}
}

func TestChannelMemoryBudget(t *testing.T) {
	for _, tc := range []struct{ sess, budget, want int }{
		{256, 256 << 20, 1 << 20},
		{64, 16 << 20, 256 << 10},
		{8, 1 << 30, chMaxRbuf},
		{100000, 1 << 20, 256 << 10},
	} {
		cl := &ChannelListener{cfg: ChannelConfig{MaxSessions: tc.sess, MemoryBudget: tc.budget}}
		if got := cl.rbufCap(); got != tc.want {
			t.Fatalf("%+v: %d", tc, got)
		}
	}
}

// fuzzSession: server Channel dengan transport net.Pipe; penyerang memegang kunci arah klien->server
// (setara klien sah yang jahat) dan bisa mengirim record apa saja.
func fuzzSession(tb testing.TB) (*Channel, *chanDir, net.Conn) {
	k := func() []byte { b := make([]byte, 64); rand.Read(b); return b }
	c2s, s2c, rs := keyPair{k(), k()}, keyPair{k(), k()}, keyPair{k(), k()}
	cfg := (&ChannelConfig{}).defaults()
	s := newChannel(cfg, false, make([]byte, 16), 1, 0, rs)
	a, b := net.Pipe()
	if err := s.attach(a, newChanDir(s2c, 1, false), newChanDir(c2s, 1, false), 0, true); err != nil {
		tb.Fatal(err)
	}
	go io.Copy(io.Discard, b) // buang keluaran server
	return s, newChanDir(c2s, 1, false), b
}

// FuzzChannelRecords: urutan record terautentikasi sembarang (DATA, ACK dengan offset liar, FIN, PING,
// BYE, tipe tak dikenal) tidak boleh membuat server panik, macet, atau melanggar invarian buffer.
func FuzzChannelRecords(f *testing.F) {
	f.Add([]byte{1, 5, 'h', 'a', 'l', 'o', '!', 3, 0, 0, 0, 0, 0, 0, 0, 6})
	f.Add([]byte{2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Add([]byte{4, 0, 5, 0, 9, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		s, d, w := fuzzSession(t)
		defer s.fail(ErrChannelClosed) // tanpa jabat tangan penutupan: penyerang tidak pernah ACK
		defer w.Close()
		go io.Copy(io.Discard, readerFunc(s.Read))
		for len(in) >= 2 && len(in) < 4096 {
			typ, n := in[0], int(in[1])
			in = in[2:]
			if n > len(in) {
				n = len(in)
			}
			body := in[:n]
			in = in[n:]
			rec := d.seal(nil, typ, body)
			w.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := w.Write(rec); err != nil {
				break // server memutus transport: sah
			}
		}
		s.mu.Lock()
		if s.sAcked > s.sSent || s.sSent > s.sEnd() || len(s.rbuf) > s.rbufCap {
			t.Fatalf("invarian rusak: acked %d sent %d end %d rbuf %d", s.sAcked, s.sSent, s.sEnd(), len(s.rbuf))
		}
		s.mu.Unlock()
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
