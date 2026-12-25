package xueue

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	chKeyOnce            sync.Once
	chSrvKey, chOtherKey *RecipientPrivateKey
	chCliKey, chCliKey2  *RecipientPrivateKey
)

func chKeys(t testing.TB) {
	chKeyOnce.Do(func() {
		var err error
		for _, k := range []**RecipientPrivateKey{&chSrvKey, &chOtherKey, &chCliKey, &chCliKey2} {
			if *k, err = GenerateRecipientKey(); err != nil {
				panic(err)
			}
		}
	})
}

type chEnv struct {
	t   testing.TB
	ln  *ChannelListener
	adr string
}

func newChEnv(t testing.TB, cfg ChannelConfig) *chEnv {
	chKeys(t)
	if cfg.ServerKey == nil {
		cfg.ServerKey = chSrvKey
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenChannel(l, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &chEnv{t: t, ln: ln, adr: l.Addr().String()}
}

func cliCfg(c ChannelConfig) *ChannelConfig {
	if c.ServerPub == nil {
		c.ServerPub = chSrvKey.Public()
	}
	return &c
}

// acceptAsync menerima satu sesi di goroutine.
func (e *chEnv) acceptAsync() chan *Channel {
	ch := make(chan *Channel, 1)
	go func() {
		s, err := e.ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- s
	}()
	return ch
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// pumpBoth mengirim a lewat x dan b lewat y bersamaan (dua arah sekaligus), lalu memeriksa keduanya utuh.
func pumpBoth(t testing.TB, x, y *Channel, a, b []byte) {
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	got := make([][]byte, 2)
	send := func(c *Channel, d []byte) {
		defer wg.Done()
		for off := 0; off < len(d); {
			n := 1 + int(d[off])*97 // potongan tulis acak-ish
			if off+n > len(d) {
				n = len(d) - off
			}
			if _, err := c.Write(d[off : off+n]); err != nil {
				errs <- err
				return
			}
			off += n
		}
		if err := c.CloseWrite(); err != nil {
			errs <- err
		}
	}
	recv := func(c *Channel, i int) {
		defer wg.Done()
		d, err := io.ReadAll(c)
		if err != nil {
			errs <- err
		}
		got[i] = d
	}
	wg.Add(4)
	go send(x, a)
	go send(y, b)
	go recv(y, 0)
	go recv(x, 1)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if sha256.Sum256(got[0]) != sha256.Sum256(a) || sha256.Sum256(got[1]) != sha256.Sum256(b) {
		t.Fatalf("data tidak utuh: %d/%d dan %d/%d byte", len(got[0]), len(a), len(got[1]), len(b))
	}
}

func closeBoth(t testing.TB, x, y *Channel) {
	var wg sync.WaitGroup
	wg.Add(2)
	for _, c := range []*Channel{x, y} {
		go func(c *Channel) {
			defer wg.Done()
			if err := c.Close(); err != nil {
				t.Error("Close:", err)
			}
		}(c)
	}
	wg.Wait()
}

func TestChannelEcho(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	acc := e.acceptAsync()
	c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	go func() { io.Copy(s, s); s.CloseWrite() }()
	msg := []byte("halo dari kanal XCH1")
	c.Write(msg)
	c.CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo: %q %v", got, err)
	}
	if c.Level() != 3 || s.Level() != 3 || s.PeerKey() != nil {
		t.Fatal("level atau kunci klien salah")
	}
	closeBoth(t, c, s)
	if _, err := c.Write([]byte("x")); err != ErrChannelClosed {
		t.Fatal("Write setelah Close:", err)
	}
}

func TestChannelBidirectionalLarge(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	acc := e.acceptAsync()
	c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	n := 24 << 20
	if testing.Short() {
		n = 4 << 20
	}
	pumpBoth(t, c, s, randBytes(n), randBytes(n)) // dua arah bersamaan: tidak boleh deadlock
	closeBoth(t, c, s)
}

func TestChannelLevels(t *testing.T) {
	for _, tc := range []struct{ cli, srvMin, want int }{{2, 0, 2}, {2, 5, 5}, {6, 3, 6}, {1, 6, 6}} {
		e := newChEnv(t, ChannelConfig{MinLevel: tc.srvMin})
		acc := e.acceptAsync()
		c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{Level: tc.cli}))
		if err != nil {
			t.Fatal(err)
		}
		s := <-acc
		if c.Level() != tc.want || s.Level() != tc.want {
			t.Fatalf("klien %d, server min %d: level %d/%d, harusnya %d", tc.cli, tc.srvMin, c.Level(), s.Level(), tc.want)
		}
		pumpBoth(t, c, s, randBytes(300000), randBytes(70000))
		closeBoth(t, c, s)
	}
}

func TestChannelWrongServerKey(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	_, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{ServerPub: chOtherKey.Public(), HandshakeTimeout: 2 * time.Second}))
	if err != ErrHandshakeRejected {
		t.Fatal("kunci server salah harus ditolak, dapat:", err)
	}
}

func TestChannelClientAuth(t *testing.T) {
	chKeys(t)
	e := newChEnv(t, ChannelConfig{AllowedClients: []*RecipientPublicKey{chCliKey.Public()}})
	acc := e.acceptAsync()
	c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{ClientKey: chCliKey}))
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	if s.PeerKey() == nil || !bytes.Equal(s.PeerKey().Bytes(), chCliKey.Public().Bytes()) {
		t.Fatal("server tidak melihat kunci klien")
	}
	pumpBoth(t, c, s, randBytes(100000), randBytes(100000))
	closeBoth(t, c, s)
	for _, k := range []*RecipientPrivateKey{chCliKey2, nil} {
		_, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{ClientKey: k, HandshakeTimeout: 2 * time.Second}))
		if err != ErrHandshakeRejected {
			t.Fatalf("klien tidak terdaftar (%v) diterima", k != nil)
		}
	}
}

// ---------------------------------------------------------------- proxy pengganggu

type proxyBehav struct {
	killAfter  func(i int) int64 // tutup setelah sebanyak ini byte server->klien (0 = tidak)
	blackhole  func(i int) int64 // berhenti meneruskan diam-diam setelah sebanyak ini byte server->klien
	s2cRec     func(i, idx int, rec []byte) [][]byte
	dropSecond func(i int) bool // buang pesan kedua klien->server (m3) lalu putuskan
}

type chProxy struct {
	l      net.Listener
	target string
	n      atomic.Int32
	mu     sync.Mutex
	first  [][]byte   // pesan pertama klien->server tiap koneksi (untuk uji replay)
	behav  proxyBehav // dijaga mu, disalin per koneksi baru
	refuse atomic.Bool
	live   []net.Conn
}

func newProxy(t testing.TB, target string) *chProxy {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &chProxy{l: l, target: target}
	t.Cleanup(func() { l.Close(); p.killAll() })
	go p.loop()
	return p
}

func (p *chProxy) addr() string { return p.l.Addr().String() }

func (p *chProxy) killAll() {
	p.mu.Lock()
	for _, c := range p.live {
		c.Close()
	}
	p.live = nil
	p.mu.Unlock()
}

func (p *chProxy) loop() {
	for {
		c, err := p.l.Accept()
		if err != nil {
			return
		}
		if p.refuse.Load() {
			c.Close()
			continue
		}
		u, err := net.Dial("tcp", p.target)
		if err != nil {
			c.Close()
			continue
		}
		i := int(p.n.Add(1)) - 1
		p.mu.Lock()
		p.live = append(p.live, c, u)
		b := p.behav
		p.mu.Unlock()
		go p.c2s(i, b, c, u)
		go p.s2c(i, b, u, c)
	}
}

// set mengubah perilaku untuk koneksi berikutnya.
func (p *chProxy) set(f func(b *proxyBehav)) {
	p.mu.Lock()
	f(&p.behav)
	p.mu.Unlock()
}

func (p *chProxy) c2s(i int, b proxyBehav, c, u net.Conn) {
	defer c.Close()
	defer u.Close()
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	m := make([]byte, binary.BigEndian.Uint32(h[:]))
	if _, err := io.ReadFull(c, m); err != nil {
		return
	}
	p.mu.Lock()
	p.first = append(p.first, append(h[:], m...))
	p.mu.Unlock()
	if _, err := u.Write(append(h[:], m...)); err != nil {
		return
	}
	if b.dropSecond != nil && b.dropSecond(i) {
		io.ReadFull(c, h[:])
		io.ReadFull(c, make([]byte, binary.BigEndian.Uint32(h[:])))
		return
	}
	io.Copy(u, c)
}

func (p *chProxy) s2c(i int, b proxyBehav, u, c net.Conn) {
	defer c.Close()
	defer u.Close()
	var kill, hole int64
	if b.killAfter != nil {
		kill = b.killAfter(i)
	}
	if b.blackhole != nil {
		hole = b.blackhole(i)
	}
	if b.s2cRec != nil {
		p.s2cRecords(i, b, u, c)
		return
	}
	var sent int64
	buf := make([]byte, 32<<10)
	for {
		n, err := u.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if kill > 0 && sent+int64(n) >= kill {
				c.Write(chunk[:kill-sent])
				return
			}
			if hole > 0 && sent+int64(n) >= hole {
				c.Write(chunk[:hole-sent])
				io.Copy(io.Discard, u) // diam: tidak ada data, tidak ada penutupan
				return
			}
			if _, err := c.Write(chunk); err != nil {
				return
			}
			sent += int64(n)
		}
		if err != nil {
			return
		}
	}
}

// s2cRecords memahami bingkai: satu pesan handshake (4 byte panjang) lalu record (2 byte panjang).
func (p *chProxy) s2cRecords(i int, b proxyBehav, u, c net.Conn) {
	var h4 [4]byte
	if _, err := io.ReadFull(u, h4[:]); err != nil {
		return
	}
	m := make([]byte, binary.BigEndian.Uint32(h4[:]))
	if _, err := io.ReadFull(u, m); err != nil {
		return
	}
	c.Write(append(h4[:], m...))
	for idx := 0; ; idx++ {
		var h [2]byte
		if _, err := io.ReadFull(u, h[:]); err != nil {
			return
		}
		rec := make([]byte, 2+int(binary.BigEndian.Uint16(h[:])))
		copy(rec, h[:])
		if _, err := io.ReadFull(u, rec[2:]); err != nil {
			return
		}
		for _, r := range b.s2cRec(i, idx, rec) {
			if _, err := c.Write(r); err != nil {
				return
			}
		}
	}
}

// loopbackIPs: alamat loopback yang bisa dipakai sebagai alamat lokal. Linux dan Windows menerima seluruh
// 127.0.0.0/8; macOS hanya 127.0.0.1 (tanpa alias), jadi di sana uji "pindah IP" memakai satu alamat saja.
var loopbackIPs = sync.OnceValue(func() []string {
	ips := []string{"127.0.0.1"}
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		if l, err := net.Listen("tcp", ip+":0"); err == nil {
			l.Close()
			ips = append(ips, ip)
		}
	}
	return ips
})

// dialVia: dial lewat proxy, bergantian dari alamat lokal yang tersedia ("pindah IP").
func dialVia(p *chProxy, alt *atomic.Int32) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		ips := loopbackIPs()
		ip := ips[int(alt.Add(1))%len(ips)]
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		return d.Dial("tcp", p.addr())
	}
}

func dialPair(t testing.TB, e *chEnv, p *chProxy, cfg ChannelConfig) (c, s *Channel) {
	acc := e.acceptAsync()
	var alt atomic.Int32
	c, err := DialChannelFunc(dialVia(p, &alt), cliCfg(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return c, <-acc
}

func TestChannelSurvivesDisconnects(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	p := newProxy(t, e.adr)
	p.set(func(b *proxyBehav) {
		b.killAfter = func(i int) int64 { return int64(400000 + i*137731%900000) } // putus setiap 0,4-1,3 MB
	})
	c, s := dialPair(t, e, p, ChannelConfig{})
	n := 16 << 20
	if testing.Short() {
		n = 4 << 20
	}
	pumpBoth(t, c, s, randBytes(n), randBytes(n/2))
	if c.Resumes() < 3 || c.Resumes() != s.Resumes() {
		t.Fatalf("resume klien %d, server %d", c.Resumes(), s.Resumes())
	}
	t.Logf("%d MiB dua arah utuh melewati %d kali putus koneksi; alamat klien terakhir di server: %v",
		n>>20, c.Resumes(), s.RemoteAddr())
	p.set(func(b *proxyBehav) { b.killAfter = nil })
	closeBoth(t, c, s)
}

func TestChannelIPChange(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	var mu sync.Mutex
	var last net.Conn
	var n atomic.Int32
	dial := func() (net.Conn, error) {
		ips := loopbackIPs()
		ip := ips[int(n.Add(1))%len(ips)]
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		c, err := d.Dial("tcp", e.adr)
		mu.Lock()
		last = c
		mu.Unlock()
		return c, err
	}
	acc := e.acceptAsync()
	c, err := DialChannelFunc(dial, cliCfg(ChannelConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	go func() { io.Copy(s, s); s.CloseWrite() }()
	var seen []string
	var got []byte
	for i := 0; i < 3; i++ {
		msg := []byte("pesan " + string(rune('A'+i)) + " ")
		c.Write(msg)
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
		seen = append(seen, s.RemoteAddr().String())
		mu.Lock()
		last.Close() // "pindah jaringan": koneksi lama mati, klien menyambung ulang dari IP lain
		mu.Unlock()
	}
	c.CloseWrite()
	rest, err := io.ReadAll(c)
	if err != nil || string(got)+string(rest) != "pesan A pesan B pesan C " {
		t.Fatalf("%q %v", string(got)+string(rest), err)
	}
	if c.Resumes() != 3 {
		t.Fatalf("resume %d, alamat %v", c.Resumes(), seen)
	}
	if len(loopbackIPs()) > 1 && seen[0][:9] == seen[1][:9] {
		t.Fatalf("alamat klien tidak berganti: %v", seen)
	}
	t.Logf("satu sesi, klien terlihat di server dari %v", seen)
	closeBoth(t, c, s)
}

func TestChannelResumeConfirmLost(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	p := newProxy(t, e.adr)
	p.set(func(b *proxyBehav) { b.dropSecond = func(i int) bool { return i == 1 } }) // m3 resume pertama tidak pernah sampai ke server
	c, s := dialPair(t, e, p, ChannelConfig{})
	pump := func(msg string) {
		c.Write([]byte(msg))
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(s, b); err != nil || string(b) != msg {
			t.Fatal("data:", string(b), err)
		}
	}
	pump("satu")
	p.killAll()
	pump("dua") // resume #1: klien sudah memutar rahasia, server hanya punya versi tertunda; resume #2 harus berhasil
	if c.Resumes() < 1 || s.Resumes() < 1 || p.n.Load() < 3 {
		t.Fatalf("resume klien %d server %d koneksi %d", c.Resumes(), s.Resumes(), p.n.Load())
	}
	closeBoth(t, c, s)
}

func TestChannelTamperReplayReorder(t *testing.T) {
	for _, mode := range []string{"ubah", "ulang", "tukar", "hapus"} {
		t.Run(mode, func(t *testing.T) {
			e := newChEnv(t, ChannelConfig{})
			p := newProxy(t, e.adr)
			var hits atomic.Int32
			var held []byte
			hook := func(i, idx int, rec []byte) [][]byte {
				if i != 0 || idx < 20 { // hanya koneksi pertama, setelah 20 record
					return [][]byte{rec}
				}
				switch mode {
				case "ubah":
					if idx == 20 {
						hits.Add(1)
						rec[len(rec)/2] ^= 0x40
					}
				case "ulang":
					if idx == 20 {
						hits.Add(1)
						return [][]byte{rec, rec}
					}
				case "tukar":
					if idx == 20 {
						held = rec
						return nil
					}
					if idx == 21 {
						hits.Add(1)
						return [][]byte{rec, held}
					}
				case "hapus":
					if idx == 20 {
						hits.Add(1)
						return nil
					}
				}
				return [][]byte{rec}
			}
			p.set(func(b *proxyBehav) { b.s2cRec = hook })
			c, s := dialPair(t, e, p, ChannelConfig{KeepAlive: 300 * time.Millisecond})
			pumpBoth(t, c, s, randBytes(1<<20), randBytes(3<<20))
			if hits.Load() == 0 || c.Resumes() < 1 {
				t.Fatalf("serangan %q tidak terjadi atau tidak terdeteksi (resume %d)", mode, c.Resumes())
			}
			closeBoth(t, c, s)
		})
	}
}

func TestChannelBlackholeDetected(t *testing.T) {
	e := newChEnv(t, ChannelConfig{KeepAlive: 200 * time.Millisecond})
	p := newProxy(t, e.adr)
	p.set(func(b *proxyBehav) {
		b.blackhole = func(i int) int64 {
			if i == 0 {
				return 200000
			}
			return 0
		}
	})
	c, s := dialPair(t, e, p, ChannelConfig{KeepAlive: 200 * time.Millisecond})
	start := time.Now()
	pumpBoth(t, c, s, randBytes(64<<10), randBytes(2<<20))
	if c.Resumes() < 1 {
		t.Fatal("koneksi mati diam-diam tidak terdeteksi")
	}
	t.Logf("koneksi diam terdeteksi lewat keepalive, transfer selesai dalam %v", time.Since(start).Round(time.Millisecond))
	closeBoth(t, c, s)
}

func TestChannelResumeReplayRejected(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	p := newProxy(t, e.adr)
	c, s := dialPair(t, e, p, ChannelConfig{})
	pumpOnce := func(msg string) {
		c.Write([]byte(msg))
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(s, b); err != nil || string(b) != msg {
			t.Fatal("data:", string(b), err)
		}
	}
	pumpOnce("a")
	p.killAll()
	pumpOnce("b") // memaksa resume
	p.mu.Lock()
	if len(p.first) < 2 {
		p.mu.Unlock()
		t.Fatal("resume tidak tertangkap proxy")
	}
	r1 := p.first[1]
	p.mu.Unlock()
	// penyerang memutar ulang pesan resume yang sudah dipakai: rahasia resume sudah diputar => ditolak
	raw, err := net.Dial("tcp", e.adr)
	if err != nil {
		t.Fatal(err)
	}
	raw.Write(r1)
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _ := raw.Read(make([]byte, 100))
	raw.Close()
	if n != 0 {
		t.Fatal("server menjawab replay resume")
	}
	pumpOnce("c") // sesi asli tetap hidup
	if c.Resumes() != 1 {
		t.Fatal("replay mengganggu sesi:", c.Resumes())
	}
	closeBoth(t, c, s)
}

func TestChannelExpires(t *testing.T) {
	e := newChEnv(t, ChannelConfig{ResumeTimeout: 300 * time.Millisecond})
	p := newProxy(t, e.adr)
	c, s := dialPair(t, e, p, ChannelConfig{ResumeTimeout: 400 * time.Millisecond})
	p.refuse.Store(true)
	p.killAll()
	_, err := c.Read(make([]byte, 1))
	if err != ErrSessionExpired {
		t.Fatal("klien:", err)
	}
	if _, err := s.Read(make([]byte, 1)); err != ErrSessionExpired {
		t.Fatal("server:", err)
	}
}

func TestChannelCloseDeliversEverything(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	p := newProxy(t, e.adr)
	// arah server->klien hanya membawa handshake dan ACK (ACK bisa digabung saat sibuk): putus tepat setelah
	// m2 (~1,2 KB) atau r2 (~100 B) plus satu-dua ACK, beberapa kali selama Close menunggu
	p.set(func(b *proxyBehav) {
		b.killAfter = func(i int) int64 {
			switch {
			case i == 0:
				return 1300
			case i < 3:
				return 200
			}
			return 0
		}
	})
	c, s := dialPair(t, e, p, ChannelConfig{})
	data := randBytes(6 << 20)
	got := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(s)
		got <- b
	}()
	c.Write(data)
	if err := c.Close(); err != nil { // kembali hanya setelah server mengonfirmasi semua data
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, data) {
		t.Fatalf("server menerima %d dari %d byte", len(b), len(data))
	}
	if c.Resumes() < 2 {
		t.Fatal("putus koneksi tidak terjadi:", c.Resumes(), "koneksi proxy", p.n.Load())
	}
	s.Close()
}

func TestChannelPeerClose(t *testing.T) {
	e := newChEnv(t, ChannelConfig{})
	acc := e.acceptAsync()
	c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	c.Write([]byte("x"))
	go c.Close()
	if b, err := io.ReadAll(s); err != nil || string(b) != "x" {
		t.Fatal("server harus mendapat data lalu EOF bersih:", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err := s.Write([]byte("y"))
		if err == ErrPeerClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Write setelah klien menutup:", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// discardConn: net.Conn palsu untuk fuzz parser handshake server.
type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Close() error                     { return nil }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }
func (discardConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }

func FuzzChannelServerHandshake(f *testing.F) {
	chKeys(f)
	cl := &ChannelListener{cfg: (&ChannelConfig{ServerKey: chSrvKey}).defaults(), sessions: map[[16]byte]*Channel{}, accept: make(chan *Channel, 1), done: make(chan struct{})}
	m1 := cat(chHeader(chTFull1, 3, 0), make([]byte, 32+1088+1184+48))
	f.Add(m1)
	f.Add(cat(chHeader(chTRes1, 3, 0), make([]byte, 48+56)))
	f.Add(cat(chHeader(chTFull1, 9, 7), []byte{1, 2, 3}))
	f.Fuzz(func(t *testing.T, m []byte) {
		if len(m) < chHdrLen || len(m) > chMaxMsg {
			return
		}
		copy(m, chMagic)
		m[4] = 1
		switch m[5] % 2 {
		case 0:
			m[5] = chTFull1
			if cl.serverFull(discardConn{}, m) == nil {
				t.Fatal("pesan acak diterima sebagai handshake")
			}
		default:
			m[5] = chTRes1
			if cl.serverResume(discardConn{}, m) == nil {
				t.Fatal("resume acak diterima")
			}
		}
	})
}

func BenchmarkChannelThroughput(b *testing.B) {
	for _, lv := range []int{3, 5, 6} {
		b.Run(map[int]string{3: "L3", 5: "L5", 6: "L6"}[lv], func(b *testing.B) {
			e := newChEnv(b, ChannelConfig{})
			acc := e.acceptAsync()
			c, err := DialChannel("tcp", e.adr, cliCfg(ChannelConfig{Level: lv}))
			if err != nil {
				b.Fatal(err)
			}
			s := <-acc
			done := make(chan int64)
			go func() { n, _ := io.Copy(io.Discard, s); done <- n }()
			buf := randBytes(1 << 20)
			b.SetBytes(int64(len(buf)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c.Write(buf)
			}
			c.CloseWrite()
			<-done
			b.StopTimer()
			c.Close()
			s.Close()
		})
	}
}

func TestChannelFakeServerReply(t *testing.T) {
	chKeys(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // server palsu: membaca m1 lalu mengirim m2 berbentuk benar tapi tanpa kunci privat server
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		readMsg(c)
		eS, _ := GenerateRecipientKey()
		writeMsg(c, chHeader(chTFull2, 3, 0), eS.Public().Bytes()[8:40], make([]byte, 1088), make([]byte, 16+48))
		io.Copy(io.Discard, c)
	}()
	_, err = DialChannel("tcp", l.Addr().String(), cliCfg(ChannelConfig{HandshakeTimeout: 2 * time.Second}))
	if err != ErrServerKey {
		t.Fatal("jawaban server palsu harus ditolak dengan ErrServerKey, dapat:", err)
	}
}
