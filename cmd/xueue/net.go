package main

// xueue serve / connect: kanal aman XCH1 (lihat channel.go di pustaka).
//
//   serve   -sk server.xsk -listen :7000                     pipa stdin/stdout untuk sesi pertama (seperti netcat)
//   serve   -sk server.xsk -listen :7000 -forward 127.0.0.1:22   tunnel: setiap sesi diteruskan ke alamat TCP
//   connect -pub server.xpk host:7000                         pipa stdin/stdout
//   connect -pub server.xpk -listen 127.0.0.1:2222 host:7000  tunnel lokal: setiap koneksi lokal jadi satu sesi

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/Xyra77/Xueue"
)

func loadPriv(path string) *xueue.RecipientPrivateKey {
	k, err := xueue.ParseRecipientPrivateKey(readSecret(path))
	if err != nil {
		fatal("%s: %v", path, err)
	}
	return k
}

func loadPub(path string) *xueue.RecipientPublicKey {
	k, err := xueue.ParseRecipientPublicKey(readAll(path))
	if err != nil {
		fatal("%s: %v", path, err)
	}
	return k
}

// bridge menyalin dua arah dengan half-close, lalu menutup keduanya.
func bridge(ch *xueue.Channel, c net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(c, ch)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(ch, c)
		ch.CloseWrite()
	}()
	wg.Wait()
	ch.Close()
	c.Close()
}

// pipeStdio: stdin -> kanal, kanal -> stdout. Selesai saat pihak lain menutup arahnya.
func pipeStdio(ch *xueue.Channel) {
	go func() {
		io.Copy(ch, os.Stdin)
		ch.CloseWrite()
	}()
	_, err := io.Copy(os.Stdout, ch)
	if cerr := ch.Close(); err == nil && cerr != nil && cerr != xueue.ErrChannelClosed {
		err = cerr
	}
	if err != nil {
		fatal("kanal: %v", err)
	}
}

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "xueue: "+format+"\n", a...) }

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	sk := fs.String("sk", "", "kunci privat server (.xsk dari pk-keygen)")
	listen := fs.String("listen", ":7000", "alamat dengar")
	forward := fs.String("forward", "", "teruskan setiap sesi ke alamat TCP ini (tanpa ini: pipa stdin/stdout, satu sesi)")
	minLevel := fs.Int("min-level", 0, "tolak sesi di bawah level ini (1..6)")
	pad := fs.Bool("pad", false, "padding pada setiap record (otomatis di level 6)")
	var allow adFlag
	fs.Var(&allow, "allow", "hanya terima klien dengan kunci publik ini (.xpk, boleh diulang)")
	maxSess := fs.Int("max-sessions", 256, "batas sesi bersamaan (sesi terputus tertua digusur saat penuh)")
	perIP := fs.Int("max-handshakes-ip", 32, "batas handshake setengah jalan per alamat IP")
	memMiB := fs.Int("memory", 256, "anggaran buffer terima semua sesi, MiB")
	open := fs.Bool("open", false, "izinkan -forward tanpa -allow (siapa pun yang punya kunci publik server bisa masuk)")
	fs.Parse(args)
	if *sk == "" || fs.NArg() != 0 {
		fatal("pakai: xueue serve -sk server.xsk [-listen :7000] [-forward host:port] [-allow klien.xpk]... [-min-level n]")
	}
	if *forward != "" && len(allow.parts) == 0 {
		if !*open {
			fatal("-forward tanpa -allow: siapa pun yang punya kunci publik server (yang memang dibagikan) bisa masuk ke %s. "+
				"Tambahkan -allow klien.xpk, atau -open bila memang disengaja", *forward)
		}
		logf("PERINGATAN: -open: siapa pun yang punya kunci publik server bisa masuk ke %s", *forward)
	}
	key := loadPriv(*sk)
	cfg := &xueue.ChannelConfig{ServerKey: key, MinLevel: *minLevel, Pad: *pad, MaxSessions: *maxSess,
		MaxHandshakesIP: *perIP, MemoryBudget: *memMiB << 20}
	for _, f := range allow.parts {
		cfg.AllowedClients = append(cfg.AllowedClients, loadPub(f))
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		fatal("%v", err)
	}
	cl, err := xueue.ListenChannel(l, cfg)
	if err != nil {
		fatal("%v", err)
	}
	logf("mendengarkan di %s, sidik jari server %s", l.Addr(), key.Public().Fingerprint())
	if len(cfg.AllowedClients) > 0 {
		logf("hanya %d klien terdaftar yang diterima", len(cfg.AllowedClients))
	}
	for {
		ch, err := cl.Accept()
		if err != nil {
			fatal("%v", err)
		}
		who := "anonim"
		if p := ch.PeerKey(); p != nil {
			who = p.Fingerprint()
		}
		logf("sesi baru dari %s, level %d, klien %s", ch.RemoteAddr(), ch.Level(), who)
		if *forward == "" {
			cl.Close() // mode pipa: satu sesi saja
			pipeStdio(ch)
			return
		}
		go func(ch *xueue.Channel) {
			c, err := net.Dial("tcp", *forward)
			if err != nil {
				logf("tidak bisa menyambung ke %s: %v", *forward, err)
				ch.Close()
				return
			}
			bridge(ch, c)
			logf("sesi selesai (%d kali tersambung ulang)", ch.Resumes())
		}(ch)
	}
}

func cmdConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	pub := fs.String("pub", "", "kunci publik server yang diharapkan (.xpk)")
	sk := fs.String("sk", "", "kunci privat klien (.xsk) bila server memakai -allow")
	level := fs.Int("level", 3, "level keamanan 1..6 (pivot kunci dan ronde; 6: tiap record, 48 ronde, padding)")
	minLevel := fs.Int("min-level", 0, "tolak bila server memberi level di bawah ini")
	pad := fs.Bool("pad", false, "padding pada setiap record")
	listen := fs.String("listen", "", "tunnel lokal: setiap koneksi ke alamat ini menjadi satu sesi")
	listenAny := fs.Bool("listen-any", false, "izinkan -listen di alamat non-loopback (tunnel terbuka untuk jaringan)")
	fs.Parse(args)
	if *pub == "" || fs.NArg() != 1 {
		fatal("pakai: xueue connect -pub server.xpk [-sk klien.xsk] [-level 3] [-listen 127.0.0.1:port] host:port")
	}
	if *level < 1 || *level > 6 {
		fatal("-level harus 1..6")
	}
	cfg := &xueue.ChannelConfig{ServerPub: loadPub(*pub), Level: *level, MinLevel: *minLevel, Pad: *pad}
	if *sk != "" {
		cfg.ClientKey = loadPriv(*sk)
	}
	addr := fs.Arg(0)
	if *listen != "" && !isLoopbackAddr(*listen) {
		if !*listenAny {
			fatal("-listen %s bukan alamat loopback: siapa pun di jaringan bisa memakai tunnel ini dengan identitasmu. "+
				"Pakai 127.0.0.1:port, atau -listen-any bila memang disengaja", *listen)
		}
		logf("PERINGATAN: -listen-any: tunnel %s terbuka untuk jaringan", *listen)
	}
	logf("sidik jari server yang diharapkan %s", cfg.ServerPub.Fingerprint())
	if *listen == "" {
		ch, err := xueue.DialChannel("tcp", addr, cfg)
		if err != nil {
			fatal("%v", err)
		}
		logf("tersambung ke %s, level %d (koneksi putus akan disambung ulang otomatis)", addr, ch.Level())
		pipeStdio(ch)
		return
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		fatal("%v", err)
	}
	logf("tunnel lokal %s -> %s", l.Addr(), addr)
	for {
		c, err := l.Accept()
		if err != nil {
			fatal("%v", err)
		}
		go func(c net.Conn) {
			ch, err := xueue.DialChannel("tcp", addr, cfg)
			if err != nil {
				logf("%v", err)
				c.Close()
				return
			}
			bridge(ch, c)
		}(c)
	}
}

// isLoopbackAddr: true untuk localhost, 127.0.0.0/8, ::1. ":port", 0.0.0.0, dan alamat lain dianggap terbuka.
func isLoopbackAddr(a string) bool {
	host, _, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
