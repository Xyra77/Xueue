# Catatan perubahan

Format mengikuti [Keep a Changelog](https://keepachangelog.com/id-ID/1.1.0/); versi mengikuti
[Semantic Versioning](https://semver.org/lang/id/). Selama versi 0.x, format file baru bisa berubah; format yang sudah
dirilis tetap bisa dibuka.

## [0.4.0] - 2026-12-26

**Perbaikan keamanan dari audit rantai serangan putaran 3** (PoC di `attack_chain3_test.go` dan
`cmd/xueue/attack_chain3_cli_test.go`, gagal pada 0.3.0 dan lolos sekarang):

| | celah | dampak | perbaikan |
|---|---|---|---|
| H | ID sesi XCH1 dikirim terbuka di setiap resume | pengamat jaringan menautkan klien lintas IP | tiket resume yang berganti setiap resume |
| I | `XUEUE_PASS` tetap di lingkungan proses | terbaca lewat /proc dan diwariskan ke proses anak | dihapus setelah dibaca |
| J | plaintext ditulis sebelum seluruh file terautentikasi | file terpotong/diubah meninggalkan plaintext di disk | ditahan di memori sampai terautentikasi (`-buffer`) |
| K, L | kerja KDF password XPW1/XUE2 tidak dibatasi | file jahat menahan `dec` sekitar 3,5 menit | memori x putaran <= 2x batas memori |
| M | kunci rahasia terbaca user lain tidak diperingatkan | kebocoran kunci lewat izin berkas | peringatan seperti ssh |
| N | `connect -listen` di alamat non-loopback | tunnel berkunci klien terbuka untuk jaringan | ditolak kecuali `-listen-any` |
| O | `serve -forward` tanpa `-allow` | layanan internal terbuka untuk siapa pun | ditolak kecuali `-open` |

Tidak kompatibel: klien < 0.4.0 tidak bisa resume ke server 0.4.0 (handshake penuh tetap). `serve -forward` tanpa
`-allow` dan `connect -listen` non-loopback kini butuh flag eksplisit.

## [0.3.0] - 2026-12-26

**Perbaikan keamanan dari audit rantai serangan putaran 2** (PoC di `attack_chain2_test.go` dan
`cmd/xueue/attack_chain2_cli_test.go`, gagal pada 0.2.0 dan lolos sekarang):

| | celah | dampak | perbaikan |
|---|---|---|---|
| D | berkas status XTL1 tidak terikat ke file | status file lain diterima; waktu korban terbuang berhari-hari sampai gagal di akhir | status memuat hash header dan ditolak untuk file lain |
| E | ukuran XDN1 dihitung dari panjang isi | dengan password umpan, penyerang membuktikan ada isi kedua dari ukuran file | kelas kontainer 1, 2, 4 ... MiB dan `-capacity`; seluruh slot (termasuk padding) diautentikasi |
| F | satu bagian XTH1 palsu memblokir pembukaan | satu pemegang jahat bisa menggagalkan semua walau bagian jujur cukup | subset dicoba sampai commitment cocok; bagian palsu dilaporkan |
| G | `dec` XTL1 langsung menghitung t berapa pun | file dengan t = 2^42 menahan proses sekitar 150 hari | perkiraan waktu sebelum mulai, tolak di atas `-max-lock` (default 720 jam) |

**XTL1 versi 2.** 34 titik periksa: puzzle palsu atau rusak ketahuan di t/4096 (sekitar 0,02% kerja), bukan di akhir.
Versi 1 tetap terbuka. Kuadrat lewat Montgomery berassembly (`big.Int.Exp` per 4096 kuadrat), 2x lebih cepat; perkiraan
waktu kini juga ditampilkan untuk penyerang dengan GMP (diukur 1,5-1,7x lebih cepat di mesin yang sama).

API: `NewThresholdReader` mengembalikan `*ThresholdReader` (dengan `BadShares`); `TimeLockState.MarshalBinary`
diganti `TimeLockPuzzle.MarshalState`; baru `WriteDeniableCapacity`, `DeniableClass`, `ErrTimeLockFake`.

## [0.2.0] - 2026-12-25

**Format baru yang jarang ada di alat enkripsi file lain** (semuanya memakai XUE3 sebagai isi):

| format | perintah | isi |
|---|---|---|
| XTH1 | `enc -threshold k -to ...`, `share`, `dec -share ...` | ambang k-dari-n: file hanya terbuka bila k penerima bekerja sama; Shamir GF(2^8) + X25519/ML-KEM-768; bagian dikirim terenkripsi ke penggabung dan terikat ke satu file |
| XTL1 | `enc -lock 72h`, `dec -state s.bin` | kunci-waktu (puzzle RSW, RSA 2048 bit): butuh t kuadrat berurutan; kemajuan bisa disimpan dan dilanjutkan |
| XDN1 | `enc -deniable -decoy umpan`, `dec -deniable` | bisa disangkal: dua password, dua isi, seluruh file tampak acak, tidak bisa dibuktikan ada isi kedua |

**XCH1 diperkuat.** Saat penuh, sesi yang paling lama terputus digusur (`ErrSessionEvicted`) alih-alih menolak klien
baru; batas handshake setengah jalan per IP (`MaxHandshakesIP`, default 32); anggaran memori buffer terima untuk semua
sesi (`MemoryBudget`, default 256 MiB). CLI `serve` mendapat `-max-sessions`, `-max-handshakes-ip`, `-memory`.
Fuzz baru `FuzzChannelRecords` mengirim urutan record terautentikasi sembarang ke mesin sesi.

**Rantai pasok CI.** Token GitHub hanya-baca untuk semua job CI (`permissions: contents: read`). ProVerif dipasang
dengan versi tetap (2.05) dari opam-repository yang dikunci ke satu commit, dan checksum sha256-nya dicocokkan.

**Kriptanalisis.** `xueueanalyze dlscan`: pemindaian differential-linear menyeluruh (semua perbedaan satu bit, topeng
satu dan dua bit, difusi ronde terakhir dikupas, koreksi Bonferroni). Hasil di `RESULTS.txt` upgrade 12.

## [0.1.0] - 2026-12-25

Rilis pertama Xueue (dulu NOL).

**Format dan mode.** XUE3 dan XRC3, mode standar yang disarankan untuk data nyata: AES-256-GCM, HKDF-SHA-512,
Argon2id (RFC 9106), X25519 + ML-KEM-768 dengan penggabung SHA3-256, lapisan XUE-AE2 opsional (`-std -xue`). XUE2 dan
XRC2 (kaskade XUE-AE2 + AES-256-GCM, padding, mode siluman, level 1..6). XUE1, XPW1, XRC1 (sepenuhnya rancangan
sendiri). NOL3, NOL2, NOL1 tetap bisa dibuka (hanya-baca).

**Kanal aman XCH1** (`xueue serve` / `connect`): handshake X25519 + ML-KEM-768 tanpa sertifikat, autentikasi klien
opsional, kaskade per record, pivot kunci per level, sesi yang bertahan saat koneksi putus atau IP berganti.

**Primitif.** Permutasi XUE-P 512 bit, hash XUE-H, hash pohon XUE-TH, XOF, MAC, AEAD XUE-AE dan XUE-AE2, tanda
tangan berstatus XUE-SIG. BLAKE2b dan Argon2id ditulis sendiri dalam Go murni (tanpa dependensi), diuji dengan vektor
RFC 7693 dan RFC 9106 serta argon2-cffi.

**Keamanan operasional.** `xueue doctor`, build `runtime/secret` (biner Linux rilis ini sudah memakainya), arena kunci
terkunci di luar heap Go, level 6 dengan cek ulang dan tanpa core dump.

**Perbaikan keamanan dari audit rantai serangan** (ketiganya ditemukan dan ditambal sebelum rilis; tiap celah punya uji
PoC di `attack_chain_test.go` yang gagal pada kode lama dan lolos sekarang):

| | celah | dampak | perbaikan |
|---|---|---|---|
| A | penyerang di jalur membuang m3 resume, lalu memutar ulang pesan resume lama yang masih sah | sesi klien mati permanen, data yang belum terkirim hilang | tiap kunci efemeral resume hanya diterima sekali per rahasia resume |
| B | batas `MaxSessions` dicek saat m1 tetapi sesi baru dicatat setelah m3; menahan banyak m3 lalu melepasnya bersamaan | batas sesi jebol (40 sesi lolos dari batas 8), tiap sesi bisa memegang sampai ~4 MiB, sehingga memori server bisa habis | slot dipesan secara atomik saat m1; batas handshake bersamaan `MaxHandshakes` (default 512) |
| C | file XUE3 jahat meminta Argon2id 1 GiB x 255 putaran | `xueue dec` atau layanan dekripsi otomatis sibuk sekitar 5 menit per file | putaran maksimal 16 dan kerja total paling banyak 4x batas memori, ditolak dalam mikrodetik |

CI menambah job `govulncheck` untuk CVE yang diketahui di pustaka standar Go.

**Analisis.** Batas jalur diferensial/linear (SAT dan DP), serangan kubus nonce, waktu konstan, neural distinguisher
yang dikalibrasi pada Speck32/64, spesifikasi lengkap (`SPEC.md`), paket reviewer (`REVIEW.md`), tantangan terbuka
(`CHALLENGE.md`).
