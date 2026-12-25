package xueue

// XCH1: kanal aman di atas TCP (atau net.Conn apa pun).
//
//   - Handshake hibrida X25519 + ML-KEM-768. Server dikenali lewat kunci publiknya (.xpk, sama dengan XRC), tanpa
//     sertifikat: hanya pemegang kunci privat yang bisa membuka enkapsulasi klien. Opsi autentikasi klien dengan
//     kunci .xsk/.xpk dan daftar izin di server.
//   - Kerahasiaan maju: X25519 efemeral dan ML-KEM-768 efemeral (tahan komputer kuantum).
//   - Dua rantai kunci terpisah (XUE-MAC dan HKDF-SHA-512); setiap record dienkripsi kaskade
//     AES-256-GCM(XUE-AE2(...)), kunci pivot satu arah sesuai level (level 5 dan 6: setiap record).
//   - Sesi bertahan saat koneksi putus atau IP berganti: klien tersambung ulang otomatis dengan handshake resume
//     (rahasia resume diputar setiap kali, X25519 efemeral baru), lalu data yang belum dikonfirmasi dikirim ulang.
//     Aplikasi tidak melihat putusnya koneksi selain jeda.
//
// Spesifikasi: SPEC.md bagian 15. Referensi jadwal kunci: tools/xueue_channel.py. EKSPERIMENTAL.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrChannelClosed: Read/Write setelah Close atau CloseWrite.
	ErrChannelClosed = errors.New("xueue: kanal sudah ditutup")
	// ErrPeerClosed: pihak lain menutup sesi sebelum mengirim semua datanya (tanpa FIN).
	ErrPeerClosed = errors.New("xueue: pihak lain menutup kanal")
	// ErrSessionExpired: koneksi putus lebih lama dari ResumeTimeout.
	ErrSessionExpired = errors.New("xueue: koneksi putus lebih lama dari batas waktu resume")
	// ErrServerKey: server tidak bisa membuktikan memegang kunci privat yang diharapkan (salah server atau MITM).
	ErrServerKey = errors.New("xueue: server tidak memegang kunci yang diharapkan (salah server atau dimanipulasi)")
	// ErrHandshakeRejected: server menutup koneksi saat handshake. Dari sisi klien penyebabnya tidak bisa dibedakan
	// (sengaja, supaya server tidak membocorkan apa pun): kunci publik server tidak cocok dengan kunci privatnya,
	// kunci klien tidak terdaftar, level, atau server penuh.
	// ErrSessionEvicted: sesi terputus digusur server karena penuh dan ada klien baru.
	ErrSessionEvicted    = errors.New("xueue: sesi digusur server (server penuh saat sesi ini terputus)")
	ErrHandshakeRejected = errors.New("xueue: server menolak handshake (kunci server tidak cocok, kunci klien tidak terdaftar, atau server penuh)")
	// ErrCloseTimeout: Close tidak mendapat konfirmasi bahwa semua data sudah diterima pihak lain.
	ErrCloseTimeout = errors.New("xueue: pihak lain tidak mengonfirmasi data terakhir sebelum batas waktu")

	errChHandshake = errors.New("xueue: handshake XCH1 gagal")
	errChProtocol  = errors.New("xueue: pelanggaran protokol XCH1")
	errChStale     = errors.New("xueue: transport lama")
)

// ChannelConfig: pengaturan kanal. Nilai nol diisi default.
type ChannelConfig struct {
	Level    int  // level yang diminta klien (1..6, default 3); server boleh menaikkan ke MinLevel-nya
	MinLevel int  // tolak sesi di bawah level ini (klien dan server)
	Pad      bool // padding Padmé pada setiap record (otomatis di level 6)

	ServerKey      *RecipientPrivateKey  // server: kunci identitas
	AllowedClients []*RecipientPublicKey // server: bila tidak nil, hanya klien dengan kunci ini yang diterima
	ServerPub      *RecipientPublicKey   // klien: kunci publik server yang diharapkan (wajib)
	ClientKey      *RecipientPrivateKey  // klien: kunci identitas (opsional)

	ResumeTimeout    time.Duration // berapa lama sesi menunggu sambungan ulang (default 60 detik)
	KeepAlive        time.Duration // PING saat diam; koneksi dianggap putus setelah 3x tanpa data (default 10 detik)
	HandshakeTimeout time.Duration // default 10 detik
	CloseTimeout     time.Duration // Close menunggu konfirmasi data terakhir (default 30 detik)
	MaxSessions      int           // server: batas sesi bersamaan (default 256)
	MaxHandshakes    int           // server: batas handshake bersamaan sebelum autentikasi (default 512)
	MaxHandshakesIP  int           // server: batas handshake bersamaan per alamat IP (default 32)
	MemoryBudget     int           // server: anggaran buffer terima semua sesi, byte (default 256 MiB)
}

const (
	chWindow   = 4 << 20  // data terkirim yang belum dikonfirmasi
	chMaxRbuf  = 4 << 20  // data diterima yang belum dibaca aplikasi
	chAckEvery = 64 << 10 // kirim ACK setiap sebanyak ini
	chMaxMsg   = 8192     // batas pesan handshake
)

func (c *ChannelConfig) defaults() ChannelConfig {
	var d ChannelConfig
	if c != nil {
		d = *c
	}
	if d.Level == 0 {
		d.Level = 3
	}
	if d.ResumeTimeout <= 0 {
		d.ResumeTimeout = 60 * time.Second
	}
	if d.KeepAlive <= 0 {
		d.KeepAlive = 10 * time.Second
	}
	if d.HandshakeTimeout <= 0 {
		d.HandshakeTimeout = 10 * time.Second
	}
	if d.CloseTimeout <= 0 {
		d.CloseTimeout = 30 * time.Second
	}
	if d.MaxSessions <= 0 {
		d.MaxSessions = 256
	}
	if d.MaxHandshakes <= 0 {
		d.MaxHandshakes = 512
	}
	if d.MaxHandshakesIP <= 0 {
		d.MaxHandshakesIP = 32
	}
	if d.MemoryBudget <= 0 {
		d.MemoryBudget = 256 << 20
	}
	return d
}

func validLevel(l int) bool { return l >= 1 && l <= 6 }

// ---------------------------------------------------------------- bingkai handshake

func writeMsg(c io.Writer, parts ...[]byte) error {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 4, 4+n)
	binary.BigEndian.PutUint32(b, uint32(n))
	for _, p := range parts {
		b = append(b, p...)
	}
	_, err := c.Write(b)
	return err
}

func readMsg(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < chHdrLen || n > chMaxMsg {
		return nil, errChHandshake
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	if string(b[:4]) != chMagic || b[4] != 1 {
		return nil, errChHandshake
	}
	return b, nil
}

func takeN(b *[]byte, n int) ([]byte, bool) {
	if len(*b) < n {
		return nil, false
	}
	x := (*b)[:n]
	*b = (*b)[n:]
	return x, true
}

// ---------------------------------------------------------------- sesi

// rsKeys: rahasia resume. used mencatat kunci efemeral klien (eC) yang sudah pernah membuka r1 di
// bawah rahasia ini, supaya r1 lama tidak bisa diputar ulang selama rahasianya belum diputar
// (celah rantai A: buang m3 resume lalu putar ulang r1 => versi tertunda klien tertimpa).
type rsKeys struct {
	x, s *lockedKey
	used map[[32]byte]struct{}
	tk   [16]byte // tiket resume: pengenal terbuka di r1, berganti setiap rahasia diputar (celah H)
}

const rsMaxUsed = 64 // klien sah hanya membuat r1 baru per percobaan sambung ulang

// newRS menyimpan rahasia resume dan menurunkan tiketnya. Tiket = SHA3-256("XCH1/ticket" || rs_x || rs_s)[:16]:
// hanya pemegang rahasia yang tahu, dan karena rahasia diputar tiap resume, pengamat melihat nilai baru setiap kali
// klien tersambung ulang (dulu ID sesi yang sama dikirim terbuka sehingga klien bisa dilacak lintas IP).
func newRS(k keyPair) *rsKeys {
	h := sha3.Sum256(cat([]byte("XCH1/ticket"), k.x, k.s)) // sebelum newLockedKey: ia menghapus sumbernya
	r := &rsKeys{x: newLockedKey(k.x), s: newLockedKey(k.s)}
	copy(r.tk[:], h[:16])
	return r
}

// markUsed mengembalikan false bila eC sudah pernah dipakai (replay) atau batas tercapai.
func (r *rsKeys) markUsed(eC []byte) bool {
	var k [32]byte
	copy(k[:], eC)
	if _, ok := r.used[k]; ok || len(r.used) >= rsMaxUsed {
		return false
	}
	if r.used == nil {
		r.used = make(map[[32]byte]struct{})
	}
	r.used[k] = struct{}{}
	return true
}

func (r *rsKeys) free() {
	if r != nil {
		r.x.free()
		r.s.free()
	}
}

type chTransport struct {
	c          net.Conn
	send, recv *chanDir
	done       chan struct{}
	readDone   chan struct{} // ditutup saat readLoop selesai
	once       sync.Once
	pingDue    bool // dijaga Channel.mu
}

func (t *chTransport) close() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		t.c.Close()
		close(t.done)
	})
}

// Channel: satu sesi XCH1. Aman dipakai satu goroutine pembaca dan satu goroutine penulis bersamaan.
type Channel struct {
	cfg      ChannelConfig
	isClient bool
	sid      [16]byte
	level    int
	flags    byte
	pad      bool
	peerKey  *RecipientPublicKey
	dial     func() (net.Conn, error)
	lis      *ChannelListener
	rbufCap  int          // batas data diterima yang belum dibaca (server: dari MemoryBudget)
	detached atomic.Int64 // server: waktu transport terakhir putus (UnixNano), 0 = tersambung

	hsMu          sync.Mutex // satu resume pada satu waktu
	rsCur, rsPend *rsKeys

	mu   sync.Mutex
	cond *sync.Cond
	tr   *chTransport

	sbuf                  []byte // data dari sAcked sampai akhir
	sAcked, sSent         uint64
	wantFin, finSent      bool
	finAcked              bool
	byeWanted, byeFlushed bool
	rbuf                  []byte
	rRecv, rAckSent       uint64
	ackDue                bool
	peerFin, peerBye      bool
	closed, reconnecting  bool
	closing               bool
	err                   error
	resumes               int
	lastSend              time.Time
	expire                *time.Timer
	remote                net.Addr
	closeTimedOut         bool
}

func newChannel(cfg ChannelConfig, client bool, sid []byte, level int, flags byte, rs keyPair) *Channel {
	s := &Channel{cfg: cfg, isClient: client, level: level, flags: flags, pad: cfg.Pad || level == 6, rsCur: newRS(rs)}
	copy(s.sid[:], sid)
	s.cond = sync.NewCond(&s.mu)
	s.rbufCap = chMaxRbuf
	return s
}

func (s *Channel) sEnd() uint64 { return s.sAcked + uint64(len(s.sbuf)) }

// Level: level yang disepakati.
func (s *Channel) Level() int { return s.level }

// Resumes: berapa kali sesi ini tersambung ulang.
func (s *Channel) Resumes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resumes
}

// RemoteAddr: alamat pihak lain pada koneksi saat ini (bisa berubah setelah resume).
func (s *Channel) RemoteAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remote
}

// PeerKey: kunci publik klien yang terautentikasi (sisi server, bila klien memakai ClientKey), atau nil.
func (s *Channel) PeerKey() *RecipientPublicKey { return s.peerKey }

// attach memasang transport baru. peerRecv = jumlah byte yang sudah diterima pihak lain.
func (s *Channel) attach(c net.Conn, send, recv *chanDir, peerRecv uint64, first bool) error {
	s.mu.Lock()
	if s.err != nil || s.closed || s.peerBye {
		err := s.err
		s.mu.Unlock()
		c.Close()
		send.wipe()
		recv.wipe()
		if err == nil {
			err = ErrChannelClosed
		}
		return err
	}
	if peerRecv < s.sAcked || peerRecv > s.sEnd() {
		s.mu.Unlock()
		c.Close()
		send.wipe()
		recv.wipe()
		s.fail(errChProtocol)
		return errChProtocol
	}
	s.sbuf = s.sbuf[peerRecv-s.sAcked:]
	s.sAcked, s.sSent = peerRecv, peerRecv
	s.finSent = false
	s.ackDue = s.rRecv > 0
	if s.expire != nil {
		s.expire.Stop()
		s.expire = nil
	}
	if !first {
		s.resumes++
	}
	c.SetDeadline(time.Time{})
	t := &chTransport{c: c, send: send, recv: recv, done: make(chan struct{}), readDone: make(chan struct{})}
	s.tr = t
	s.detached.Store(0)
	s.remote = c.RemoteAddr()
	s.lastSend = time.Now()
	s.cond.Broadcast()
	s.mu.Unlock()
	go s.writeLoop(t)
	go s.readLoop(t)
	go s.ticker(t)
	return nil
}

// detach melepas transport saat ini tanpa memicu sambung ulang (dipakai server saat resume diterima).
func (s *Channel) detach() {
	s.mu.Lock()
	t := s.tr
	s.tr = nil
	s.cond.Broadcast()
	s.mu.Unlock()
	t.close()
}

func (s *Channel) breakTransport(t *chTransport) {
	s.mu.Lock()
	if s.tr != t {
		s.mu.Unlock()
		t.close()
		return
	}
	s.tr = nil
	s.detached.Store(time.Now().UnixNano())
	s.cond.Broadcast()
	t.close()
	if s.closed || s.peerBye || s.err != nil || s.byeFlushed {
		s.mu.Unlock()
		return
	}
	if s.isClient {
		if !s.reconnecting {
			s.reconnecting = true
			go s.reconnect()
		}
	} else if s.expire == nil {
		s.expire = time.AfterFunc(s.cfg.ResumeTimeout, func() {
			s.mu.Lock()
			dead := s.tr == nil
			s.mu.Unlock()
			if dead {
				s.fail(ErrSessionExpired)
			}
		})
	}
	s.mu.Unlock()
}

func (s *Channel) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	t := s.tr
	s.tr = nil
	s.cond.Broadcast()
	s.mu.Unlock()
	t.close()
	s.release()
}

// release menghapus rahasia resume dan melepas sesi dari daftar server.
func (s *Channel) release() {
	s.hsMu.Lock()
	s.rsCur.free()
	s.rsPend.free()
	s.rsCur, s.rsPend = nil, nil
	s.hsMu.Unlock()
	if s.lis != nil {
		s.lis.remove(s)
	}
}

func (s *Channel) ticker(t *chTransport) {
	tk := time.NewTicker(s.cfg.KeepAlive / 2)
	defer tk.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tk.C:
			s.mu.Lock()
			if s.tr == t {
				if time.Since(s.lastSend) >= s.cfg.KeepAlive/2 {
					t.pingDue = true
				}
				if s.rRecv > s.rAckSent {
					s.ackDue = true
				}
				s.cond.Broadcast()
			}
			s.mu.Unlock()
		}
	}
}

func (s *Channel) writeLoop(t *chTransport) {
	defer t.send.wipe()
	bw := bufio.NewWriterSize(t.c, 64<<10)
	rec := make([]byte, 0, chMaxRecord)
	chunk := make([]byte, chMaxBody)
	var small [9]byte
	for {
		var typ byte
		var body []byte
		s.mu.Lock()
		for typ == 0 {
			if s.tr != t {
				s.mu.Unlock()
				return
			}
			switch {
			case s.ackDue:
				binary.BigEndian.PutUint64(small[:8], s.rRecv)
				small[8] = 0
				if s.peerFin {
					small[8] = 1
				}
				typ, body = recAck, small[:9]
				s.rAckSent, s.ackDue = s.rRecv, false
			case s.sSent < s.sEnd():
				off := s.sSent - s.sAcked
				n := copy(chunk, s.sbuf[off:])
				typ, body = recData, chunk[:n]
				s.sSent += uint64(n)
			case s.wantFin && !s.finSent:
				binary.BigEndian.PutUint64(small[:8], s.sEnd())
				typ, body = recFin, small[:8]
				s.finSent = true
			case s.byeWanted && !s.byeFlushed:
				typ, body = recBye, nil
			case t.pingDue:
				typ, body = recPing, nil
				t.pingDue = false
			default:
				if bw.Buffered() > 0 {
					s.mu.Unlock()
					err := bw.Flush()
					s.mu.Lock()
					if err != nil {
						s.mu.Unlock()
						s.breakTransport(t)
						return
					}
					continue
				}
				s.cond.Wait()
			}
		}
		s.lastSend = time.Now()
		s.mu.Unlock()
		rec = t.send.seal(rec[:0], typ, body) // hanya goroutine ini yang memakai t.send
		_, err := bw.Write(rec)
		if err == nil && typ == recBye {
			err = bw.Flush()
			s.mu.Lock()
			s.byeFlushed = true
			s.cond.Broadcast()
			s.mu.Unlock()
		}
		if err != nil {
			s.breakTransport(t)
			return
		}
	}
}

func (s *Channel) readLoop(t *chTransport) {
	defer close(t.readDone)
	defer t.recv.wipe()
	br := bufio.NewReaderSize(t.c, 64<<10)
	buf := make([]byte, chMaxRecord)
	var hdr [2]byte
	for {
		t.c.SetReadDeadline(time.Now().Add(3 * s.cfg.KeepAlive))
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			s.breakTransport(t)
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < chRecOverhead || n > len(buf) {
			s.breakTransport(t)
			return
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			s.breakTransport(t)
			return
		}
		typ, body, err := t.recv.open(hdr[:], buf[:n]) // hanya goroutine ini yang memakai t.recv
		if err != nil {
			// record rusak/dimanipulasi: putuskan transport ini saja; sesi tersambung ulang dan data dikirim ulang
			s.breakTransport(t)
			return
		}
		s.mu.Lock()
		if s.tr != t {
			s.mu.Unlock()
			return
		}
		err = s.handleLocked(t, typ, body)
		s.mu.Unlock()
		if err == errChStale {
			return
		}
		if err != nil {
			s.fail(err)
			return
		}
		if typ == recBye {
			t.close()
			return
		}
	}
}

// handleLocked memproses satu record terautentikasi. Dipanggil dengan s.mu terkunci.
func (s *Channel) handleLocked(t *chTransport, typ byte, body []byte) error {
	switch typ {
	case recData:
		if s.peerFin {
			return errChProtocol
		}
		for len(s.rbuf) >= s.rbufCap && s.tr == t && s.err == nil && !s.closing {
			s.cond.Wait()
		}
		if s.tr != t {
			return errChStale // tidak dihitung: akan dikirim ulang setelah resume
		}
		if !s.closing { // saat Close, data masuk tetap dikonfirmasi tetapi dibuang
			s.rbuf = append(s.rbuf, body...)
		}
		s.rRecv += uint64(len(body))
		if s.rRecv-s.rAckSent >= chAckEvery {
			s.ackDue = true
		}
	case recAck:
		if len(body) != 9 || body[8] > 1 {
			return errChProtocol
		}
		off := binary.BigEndian.Uint64(body)
		if off > s.sSent {
			return errChProtocol
		}
		if off > s.sAcked {
			s.sbuf = s.sbuf[off-s.sAcked:]
			s.sAcked = off
		}
		if body[8] == 1 {
			if !s.wantFin || off != s.sEnd() {
				return errChProtocol
			}
			s.finAcked = true
		}
	case recFin:
		if len(body) != 8 || binary.BigEndian.Uint64(body) != s.rRecv {
			return errChProtocol
		}
		s.peerFin = true
		s.ackDue = true
	case recPing:
		if len(body) != 0 {
			return errChProtocol
		}
	case recBye:
		if len(body) != 0 {
			return errChProtocol
		}
		s.peerBye = true
		s.tr = nil
		go s.release()
	default:
		return errChProtocol
	}
	s.cond.Broadcast()
	return nil
}

// Read membaca data. io.EOF setelah pihak lain memanggil CloseWrite/Close dan semua data sudah dibaca.
func (s *Channel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.rbuf) == 0 {
		switch {
		case s.peerFin:
			return 0, io.EOF
		case s.err != nil:
			return 0, s.err
		case s.peerBye:
			return 0, ErrPeerClosed
		case s.closed:
			return 0, ErrChannelClosed
		}
		s.cond.Wait()
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	if len(s.rbuf) == 0 {
		s.rbuf = nil
	}
	s.cond.Broadcast()
	return n, nil
}

// Write menaruh data di antrean kirim (memblokir bila 4 MiB belum dikonfirmasi pihak lain).
func (s *Channel) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := 0
	for len(p) > 0 {
		switch {
		case s.err != nil:
			return done, s.err
		case s.wantFin || s.closed:
			return done, ErrChannelClosed
		case s.peerBye:
			return done, ErrPeerClosed
		}
		space := chWindow - int(s.sEnd()-s.sAcked)
		if space <= 0 {
			s.cond.Wait()
			continue
		}
		if space > len(p) {
			space = len(p)
		}
		s.sbuf = append(s.sbuf, p[:space]...)
		p = p[space:]
		done += space
		s.cond.Broadcast()
	}
	return done, nil
}

// CloseWrite: tidak ada data lagi dari sisi ini (pihak lain mendapat io.EOF setelah semua data diterima).
func (s *Channel) CloseWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrChannelClosed
	}
	s.wantFin = true
	s.cond.Broadcast()
	return nil
}

// Close mengirim sisa data, menunggu konfirmasi pihak lain (paling lama CloseTimeout), lalu mengakhiri sesi.
func (s *Channel) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.wantFin = true
	s.closing = true
	s.rbuf = nil
	timer := time.AfterFunc(s.cfg.CloseTimeout, func() {
		s.mu.Lock()
		s.closeTimedOut = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer timer.Stop()
	s.cond.Broadcast()
	for !s.finAcked && s.err == nil && !s.peerBye && !s.closeTimedOut {
		s.cond.Wait()
	}
	var result error
	if !s.finAcked && s.err == nil && !s.peerBye {
		result = ErrCloseTimeout
	}
	if s.tr != nil && !s.peerBye && s.err == nil {
		s.byeWanted = true
		s.cond.Broadcast()
		stop := time.Now().Add(2 * time.Second)
		for !s.byeFlushed && s.tr != nil && time.Now().Before(stop) {
			s.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			s.mu.Lock()
		}
		// Penutupan TCP yang sopan: kirim FIN (half-close), lalu tunggu pihak lain menutup setelah membaca BYE.
		// Menutup soket langsung saat masih ada data belum terbaca membuat OS mengirim RST (terutama Windows),
		// dan RST bisa membuang BYE yang belum sempat dibaca pihak lain.
		if t := s.tr; t != nil && s.byeFlushed {
			s.mu.Unlock()
			if hc, ok := t.c.(interface{ CloseWrite() error }); ok {
				hc.CloseWrite()
			}
			select {
			case <-t.readDone:
			case <-time.After(time.Second):
			}
			s.mu.Lock()
		}
	}
	s.closed = true
	t := s.tr
	s.tr = nil
	if s.expire != nil {
		s.expire.Stop()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	t.close()
	s.release()
	return result
}

// ---------------------------------------------------------------- klien

// DialChannel membuka kanal XCH1 ke addr dan tersambung ulang otomatis ke alamat yang sama bila koneksi putus.
func DialChannel(network, addr string, cfg *ChannelConfig) (*Channel, error) {
	c := cfg.defaults()
	return DialChannelFunc(func() (net.Conn, error) { return net.DialTimeout(network, addr, c.HandshakeTimeout) }, cfg)
}

// DialChannelFunc seperti DialChannel, dengan fungsi dial sendiri (dipanggil lagi untuk setiap sambung ulang;
// alamat lokal boleh berbeda setiap kali).
func DialChannelFunc(dial func() (net.Conn, error), cfg *ChannelConfig) (*Channel, error) {
	c := cfg.defaults()
	if c.ServerPub == nil {
		return nil, errors.New("xueue: ServerPub wajib diisi")
	}
	if !validLevel(c.Level) || c.MinLevel < 0 || c.MinLevel > 6 {
		return nil, errors.New("xueue: level harus 1..6")
	}
	if c.Level < c.MinLevel {
		c.Level = c.MinLevel
	}
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(c.HandshakeTimeout))
	r, err := clientFull(conn, &c)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s := newChannel(c, true, r.sid, r.level, r.flags, r.rs)
	s.dial = dial
	if err := s.attach(conn, newChanDir(r.c2s, r.level, s.pad), newChanDir(r.s2c, r.level, false), 0, true); err != nil {
		return nil, err
	}
	return s, nil
}

type hsResult struct {
	sid          []byte
	level        int
	flags        byte
	c2s, s2c, rs keyPair
}

func clientFull(conn net.Conn, c *ChannelConfig) (*hsResult, error) {
	eC, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dkE, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ss1, ctS := c.ServerPub.m.Encapsulate()
	dh1, err := eC.ECDH(c.ServerPub.x)
	if err != nil {
		return nil, err
	}
	var flags byte
	var payload1 []byte
	if c.ClientKey != nil {
		flags = chFlagAuth
		payload1 = c.ClientKey.Public().Bytes()
	}
	m1h := cat(chHeader(chTFull1, byte(c.Level), flags), eC.PublicKey().Bytes(), ctS, dkE.EncapsulationKey().Bytes())
	h := newHS(cat([]byte("XCH1/full"), c.ServerPub.Bytes()))
	defer h.wipe()
	h.absorb(m1h)
	h.mix(ss1)
	h.mix(dh1)
	wipeBytes(ss1)
	wipeBytes(dh1)
	c1 := h.seal("m1", payload1)
	if err := writeMsg(conn, m1h, c1); err != nil {
		return nil, err
	}
	m2, err := readMsg(conn)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, err
		}
		return nil, ErrHandshakeRejected
	}
	rest := m2[chHdrLen:]
	ctLen := mlkem.CiphertextSize768
	need := 32 + ctLen
	if flags&chFlagAuth != 0 {
		need += ctLen
	}
	lvl := int(m2[6])
	if m2[5] != chTFull2 || m2[7] != flags || lvl < c.Level || lvl < c.MinLevel || !validLevel(lvl) || len(rest) < need {
		return nil, ErrServerKey
	}
	m2h := m2[:chHdrLen+need]
	eSb, _ := takeN(&rest, 32)
	ctE, _ := takeN(&rest, ctLen)
	eS, err := ecdh.X25519().NewPublicKey(eSb)
	if err != nil {
		return nil, ErrServerKey
	}
	h.absorb(m2h)
	dh2, err := eC.ECDH(eS)
	if err != nil {
		return nil, ErrServerKey
	}
	ss2, err := dkE.Decapsulate(ctE)
	if err != nil {
		return nil, ErrServerKey
	}
	h.mix(dh2)
	h.mix(ss2)
	wipeBytes(dh2)
	wipeBytes(ss2)
	if flags&chFlagAuth != 0 {
		ctC, _ := takeN(&rest, ctLen)
		dh3, err := c.ClientKey.x.ECDH(eS)
		if err != nil {
			return nil, ErrServerKey
		}
		ss3, err := c.ClientKey.m.Decapsulate(ctC)
		if err != nil {
			return nil, ErrServerKey
		}
		h.mix(dh3)
		h.mix(ss3)
		wipeBytes(dh3)
		wipeBytes(ss3)
	}
	p2, err := h.open("m2", rest)
	if err != nil || len(p2) != 16 {
		return nil, ErrServerKey
	}
	c2s, s2c, rs, m3 := h.finish()
	if err := writeMsg(conn, m3); err != nil {
		c2s.wipe()
		s2c.wipe()
		rs.wipe()
		return nil, err
	}
	return &hsResult{sid: p2, level: lvl, flags: flags, c2s: c2s, s2c: s2c, rs: rs}, nil
}

func (s *Channel) reconnect() {
	deadline := time.Now().Add(s.cfg.ResumeTimeout)
	backoff := 20 * time.Millisecond
	for time.Now().Before(deadline) {
		s.mu.Lock()
		stop := s.closed || s.err != nil || s.peerBye
		s.mu.Unlock()
		if stop {
			break
		}
		conn, err := s.dial()
		if err == nil {
			err = s.clientResume(conn)
			if err == nil {
				s.mu.Lock()
				s.reconnecting = false
				s.mu.Unlock()
				return
			}
			conn.Close()
		}
		time.Sleep(backoff)
		if backoff *= 2; backoff > 2*time.Second {
			backoff = 2 * time.Second
		}
	}
	s.mu.Lock()
	s.reconnecting = false
	stop := s.closed || s.err != nil || s.peerBye
	s.mu.Unlock()
	if !stop {
		s.fail(ErrSessionExpired)
	}
}

func (s *Channel) clientResume(conn net.Conn) error {
	s.hsMu.Lock()
	defer s.hsMu.Unlock()
	if s.rsCur == nil {
		return ErrChannelClosed
	}
	conn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	s.mu.Lock()
	recvd := s.rRecv
	s.mu.Unlock()
	eC, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	r1h := cat(chHeader(chTRes1, byte(s.level), s.flags), s.rsCur.tk[:], eC.PublicKey().Bytes())
	h := newHS(cat([]byte("XCH1/resume"), s.sid[:]))
	defer h.wipe()
	h.mixPair(s.rsCur.x.b, s.rsCur.s.b)
	h.absorb(r1h)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], recvd)
	c1 := h.seal("r1", u[:])
	if err := writeMsg(conn, r1h, c1); err != nil {
		return err
	}
	m, err := readMsg(conn)
	if err != nil {
		return err
	}
	if m[5] != chTRes2 || int(m[6]) != s.level || m[7] != s.flags || len(m) < chHdrLen+32 {
		return errChHandshake
	}
	r2h, rest := m[:chHdrLen+32], m[chHdrLen+32:]
	eS, err := ecdh.X25519().NewPublicKey(r2h[chHdrLen:])
	if err != nil {
		return errChHandshake
	}
	h.absorb(r2h)
	dh, err := eC.ECDH(eS)
	if err != nil {
		return errChHandshake
	}
	h.mix(dh)
	wipeBytes(dh)
	p2, err := h.open("r2", rest)
	if err != nil || len(p2) != 8 {
		return errChHandshake
	}
	peerRecv := binary.BigEndian.Uint64(p2)
	c2s, s2c, rs, m3 := h.finish()
	if err := writeMsg(conn, m3); err != nil {
		c2s.wipe()
		s2c.wipe()
		rs.wipe()
		return err
	}
	// rahasia resume diputar setelah m3 terkirim; server menyimpan versi tertunda bila m3 tidak sampai
	s.rsCur.free()
	s.rsCur = newRS(rs)
	return s.attach(conn, newChanDir(c2s, s.level, s.pad), newChanDir(s2c, s.level, false), peerRecv, false)
}

// ---------------------------------------------------------------- server

// ChannelListener menerima kanal XCH1 dan menangani sambung ulang sesi yang sudah ada.
type ChannelListener struct {
	l        net.Listener
	cfg      ChannelConfig
	allowed  [][]byte
	mu       sync.Mutex
	sessions map[[16]byte]*Channel
	tickets  map[[16]byte]*Channel // tiket resume (saat ini dan tertunda) -> sesi (dijaga mu)
	pending  int                   // slot sesi yang sedang dipesan handshake penuh (dijaga mu)
	hsSem    chan struct{}         // batas handshake bersamaan sebelum autentikasi
	hsPerIP  map[string]int        // handshake yang sedang berjalan per IP (dijaga mu)
	evicted  int                   // jumlah sesi terputus yang digusur karena server penuh (dijaga mu)
	accept   chan *Channel
	done     chan struct{}
	once     sync.Once
}

// ListenChannel membungkus listener (biasanya TCP). cfg.ServerKey wajib.
func ListenChannel(l net.Listener, cfg *ChannelConfig) (*ChannelListener, error) {
	c := cfg.defaults()
	if c.ServerKey == nil {
		return nil, errors.New("xueue: ServerKey wajib diisi")
	}
	if c.MinLevel < 0 || c.MinLevel > 6 {
		return nil, errors.New("xueue: level harus 1..6")
	}
	cl := &ChannelListener{l: l, cfg: c, sessions: map[[16]byte]*Channel{}, accept: make(chan *Channel, 16), hsSem: make(chan struct{}, c.MaxHandshakes), hsPerIP: map[string]int{}, tickets: map[[16]byte]*Channel{}, done: make(chan struct{})}
	if c.AllowedClients != nil {
		cl.allowed = [][]byte{}
		for _, p := range c.AllowedClients {
			cl.allowed = append(cl.allowed, p.Bytes())
		}
	}
	go cl.acceptLoop()
	return cl, nil
}

// Accept menunggu sesi baru (sambung ulang sesi lama tidak muncul di sini).
func (cl *ChannelListener) Accept() (*Channel, error) {
	select {
	case s := <-cl.accept:
		return s, nil
	case <-cl.done:
		return nil, net.ErrClosed
	}
}

// Addr: alamat listener.
func (cl *ChannelListener) Addr() net.Addr { return cl.l.Addr() }

// Close berhenti menerima koneksi baru dan sambung ulang. Sesi yang sedang hidup tetap berjalan.
func (cl *ChannelListener) Close() error {
	cl.once.Do(func() { close(cl.done) })
	return cl.l.Close()
}

// oldestDetachedLocked: sesi terputus paling lama, atau nil. Dipanggil dengan cl.mu terkunci.
func (cl *ChannelListener) oldestDetachedLocked() *Channel {
	var best *Channel
	var bt int64
	for _, s := range cl.sessions {
		if d := s.detached.Load(); d != 0 && (best == nil || d < bt) {
			best, bt = s, d
		}
	}
	return best
}

// rbufCap membagi MemoryBudget rata ke MaxSessions (min 256 KiB, maks 4 MiB per sesi).
func (cl *ChannelListener) rbufCap() int {
	n := cl.cfg.MemoryBudget / cl.cfg.MaxSessions
	return max(256<<10, min(chMaxRbuf, n))
}

// Evicted: jumlah sesi terputus yang digusur karena server penuh.
func (cl *ChannelListener) Evicted() int {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return cl.evicted
}

func hostOf(a net.Addr) string {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.String()
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

func (cl *ChannelListener) remove(s *Channel) {
	cl.mu.Lock()
	if cl.sessions[s.sid] == s {
		delete(cl.sessions, s.sid)
	}
	for tk, o := range cl.tickets {
		if o == s {
			delete(cl.tickets, tk)
		}
	}
	cl.mu.Unlock()
}

// dropTicket melepas tiket milik rahasia resume r (nil diabaikan).
func (cl *ChannelListener) dropTicket(r *rsKeys) {
	if r == nil {
		return
	}
	cl.mu.Lock()
	delete(cl.tickets, r.tk)
	cl.mu.Unlock()
}

func (cl *ChannelListener) acceptLoop() {
	for {
		c, err := cl.l.Accept()
		if err != nil {
			select {
			case <-cl.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ip := hostOf(c.RemoteAddr())
		cl.mu.Lock()
		perIP := cl.hsPerIP[ip] < cl.cfg.MaxHandshakesIP
		if perIP {
			cl.hsPerIP[ip]++
		}
		cl.mu.Unlock()
		if !perIP {
			c.Close() // satu alamat membuka terlalu banyak handshake setengah jalan
			continue
		}
		done := func() {
			cl.mu.Lock()
			if cl.hsPerIP[ip]--; cl.hsPerIP[ip] <= 0 {
				delete(cl.hsPerIP, ip)
			}
			cl.mu.Unlock()
		}
		select {
		case cl.hsSem <- struct{}{}:
			go func() {
				defer func() { <-cl.hsSem; done() }()
				cl.handshake(c)
			}()
		default:
			done()
			c.Close() // terlalu banyak handshake setengah jalan: tolak murah, jangan menumpuk goroutine
		}
	}
}

func (cl *ChannelListener) handshake(c net.Conn) {
	c.SetDeadline(time.Now().Add(cl.cfg.HandshakeTimeout))
	m, err := readMsg(c)
	if err == nil {
		switch m[5] {
		case chTFull1:
			err = cl.serverFull(c, m)
		case chTRes1:
			err = cl.serverResume(c, m)
		default:
			err = errChHandshake
		}
	}
	if err != nil {
		c.Close()
	}
}

func (cl *ChannelListener) serverFull(conn net.Conn, m1 []byte) error {
	c := &cl.cfg
	lvl, flags := int(m1[6]), m1[7]
	ctLen := mlkem.CiphertextSize768
	rest := m1[chHdrLen:]
	if !validLevel(lvl) || flags&^chFlagAuth != 0 || len(rest) < 32+ctLen+mlkem.EncapsulationKeySize768 {
		return errChHandshake
	}
	m1h := m1[:chHdrLen+32+ctLen+mlkem.EncapsulationKeySize768]
	eCb, _ := takeN(&rest, 32)
	ctS, _ := takeN(&rest, ctLen)
	ekb, _ := takeN(&rest, mlkem.EncapsulationKeySize768)
	eC, err := ecdh.X25519().NewPublicKey(eCb)
	if err != nil {
		return errChHandshake
	}
	ekE, err := mlkem.NewEncapsulationKey768(ekb)
	if err != nil {
		return errChHandshake
	}
	h := newHS(cat([]byte("XCH1/full"), c.ServerKey.Public().Bytes()))
	defer h.wipe()
	h.absorb(m1h)
	ss1, err := c.ServerKey.m.Decapsulate(ctS)
	if err != nil {
		return errChHandshake
	}
	dh1, err := c.ServerKey.x.ECDH(eC)
	if err != nil {
		return errChHandshake
	}
	h.mix(ss1)
	h.mix(dh1)
	wipeBytes(ss1)
	wipeBytes(dh1)
	p1, err := h.open("m1", rest)
	if err != nil {
		return err
	}
	var peer *RecipientPublicKey
	if flags&chFlagAuth != 0 {
		if peer, err = ParseRecipientPublicKey(p1); err != nil {
			return errChHandshake
		}
	} else if len(p1) != 0 {
		return errChHandshake
	}
	if cl.allowed != nil {
		ok := false
		if peer != nil {
			pb := peer.Bytes()
			for _, a := range cl.allowed {
				ok = ok || bytes.Equal(a, pb)
			}
		}
		if !ok {
			return errChHandshake
		}
	}
	if lvl < c.MinLevel {
		lvl = c.MinLevel
	}
	// pesan slot secara atomik sekarang dan lepaskan setelah sesi tercatat atau gagal: cek lalu catat
	// terpisah (sebelumnya) membiarkan banyak handshake yang menahan m3 lolos bersamaan (celah rantai B)
	cl.mu.Lock()
	full := len(cl.sessions)+cl.pending >= c.MaxSessions
	var victim *Channel
	if full {
		// penuh: gusur sesi yang paling lama terputus (menunggu resume), bukan menolak klien baru
		if victim = cl.oldestDetachedLocked(); victim != nil {
			delete(cl.sessions, victim.sid)
			cl.evicted++
			full = false
		}
	}
	if !full {
		cl.pending++
	}
	cl.mu.Unlock()
	if victim != nil {
		victim.fail(ErrSessionEvicted)
	}
	if full {
		return errChHandshake
	}
	reserved := true
	defer func() {
		if reserved {
			cl.mu.Lock()
			cl.pending--
			cl.mu.Unlock()
		}
	}()
	eS, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ss2, ctE := ekE.Encapsulate()
	dh2, err := eS.ECDH(eC)
	if err != nil {
		return errChHandshake
	}
	parts := [][]byte{chHeader(chTFull2, byte(lvl), flags), eS.PublicKey().Bytes(), ctE}
	var ss3, ctC, dh3 []byte
	if peer != nil {
		ss3, ctC = peer.m.Encapsulate()
		if dh3, err = eS.ECDH(peer.x); err != nil {
			return errChHandshake
		}
		parts = append(parts, ctC)
	}
	m2h := cat(parts...)
	h.absorb(m2h)
	h.mix(dh2)
	h.mix(ss2)
	wipeBytes(dh2)
	wipeBytes(ss2)
	if peer != nil {
		h.mix(dh3)
		h.mix(ss3)
		wipeBytes(dh3)
		wipeBytes(ss3)
	}
	sid := make([]byte, 16)
	if _, err := rand.Read(sid); err != nil {
		return err
	}
	c2 := h.seal("m2", sid)
	c2s, s2c, rs, m3want := h.finish()
	wipeAll := func() { c2s.wipe(); s2c.wipe(); rs.wipe() }
	if err := writeMsg(conn, m2h, c2); err != nil {
		wipeAll()
		return err
	}
	m3, err := readMsg(conn)
	if err != nil || subtle.ConstantTimeCompare(m3, m3want) != 1 {
		wipeAll()
		return errChHandshake
	}
	s := newChannel(cl.cfg, false, sid, lvl, flags, rs)
	s.rbufCap = cl.rbufCap()
	s.peerKey = peer
	s.lis = cl
	cl.mu.Lock()
	cl.sessions[s.sid] = s
	cl.tickets[s.rsCur.tk] = s
	cl.pending--
	reserved = false
	cl.mu.Unlock()
	if err := s.attach(conn, newChanDir(s2c, lvl, s.pad), newChanDir(c2s, lvl, false), 0, true); err != nil {
		return err
	}
	select {
	case cl.accept <- s:
	case <-cl.done:
		s.Close()
	}
	return nil
}

func (cl *ChannelListener) serverResume(conn net.Conn, r1 []byte) error {
	if len(r1) < chHdrLen+48 {
		return errChHandshake
	}
	var tk [16]byte
	copy(tk[:], r1[chHdrLen:chHdrLen+16])
	select {
	case <-cl.done:
		return net.ErrClosed
	default:
	}
	cl.mu.Lock()
	s := cl.tickets[tk]
	cl.mu.Unlock()
	if s == nil || int(r1[6]) != s.level || r1[7] != s.flags {
		return errChHandshake
	}
	s.hsMu.Lock()
	defer s.hsMu.Unlock()
	r1h, rest := r1[:chHdrLen+48], r1[chHdrLen+48:]
	eC, err := ecdh.X25519().NewPublicKey(r1h[chHdrLen+16:])
	if err != nil {
		return errChHandshake
	}
	// coba rahasia saat ini, lalu yang tertunda (bila m3 resume sebelumnya tidak sampai ke sini)
	var h *hsState
	var p1 []byte
	usedPending := false
	for i, cand := range []*rsKeys{s.rsCur, s.rsPend} {
		if cand == nil {
			continue
		}
		hh := newHS(cat([]byte("XCH1/resume"), s.sid[:]))
		hh.mixPair(cand.x.b, cand.s.b)
		hh.absorb(r1h)
		if p, err := hh.open("r1", rest); err == nil && len(p) == 8 {
			if !cand.markUsed(r1h[chHdrLen+16:]) {
				hh.wipe()
				return errChHandshake // r1 sah tapi sudah pernah dipakai: replay
			}
			h, p1, usedPending = hh, p, i == 1
			break
		}
		hh.wipe()
	}
	if h == nil {
		return errChHandshake
	}
	defer h.wipe()
	if usedPending {
		cl.dropTicket(s.rsCur)
		s.rsCur.free()
		s.rsCur, s.rsPend = s.rsPend, nil
	}
	clientRecv := binary.BigEndian.Uint64(p1)
	s.detach() // transport lama (bila masih dianggap hidup) dilepas sebelum posisi terima dicatat
	s.mu.Lock()
	recvd := s.rRecv
	s.mu.Unlock()
	eS, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	r2h := cat(chHeader(chTRes2, byte(s.level), s.flags), eS.PublicKey().Bytes())
	h.absorb(r2h)
	dh, err := eS.ECDH(eC)
	if err != nil {
		return errChHandshake
	}
	h.mix(dh)
	wipeBytes(dh)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], recvd)
	c2 := h.seal("r2", u[:])
	c2s, s2c, rs, m3want := h.finish()
	cl.dropTicket(s.rsPend)
	s.rsPend.free()
	s.rsPend = newRS(rs)
	cl.mu.Lock()
	if cl.sessions[s.sid] == s {
		cl.tickets[s.rsPend.tk] = s
	}
	cl.mu.Unlock()
	if err := writeMsg(conn, r2h, c2); err != nil {
		c2s.wipe()
		s2c.wipe()
		s.breakTransport(nil)
		return err
	}
	m3, err := readMsg(conn)
	if err != nil || subtle.ConstantTimeCompare(m3, m3want) != 1 {
		c2s.wipe()
		s2c.wipe()
		s.breakTransport(nil)
		return errChHandshake
	}
	cl.dropTicket(s.rsCur)
	s.rsCur.free()
	s.rsCur, s.rsPend = s.rsPend, nil
	return s.attach(conn, newChanDir(s2c, s.level, s.pad), newChanDir(c2s, s.level, false), clientRecv, false)
}

// Fingerprint: sidik jari pendek kunci publik (XUE-H 128 bit), untuk dibandingkan lewat jalur lain.
func (p *RecipientPublicKey) Fingerprint() string {
	h, _ := Sum(p.Bytes(), 16)
	const hexd = "0123456789abcdef"
	out := []byte("xue:")
	for i, b := range h {
		if i > 0 && i%2 == 0 {
			out = append(out, '-')
		}
		out = append(out, hexd[b>>4], hexd[b&15])
	}
	return string(out)
}
