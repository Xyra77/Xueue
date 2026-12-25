<p align="center">
  <img src="docs/logo.png" alt="Logo Xueue" width="300">
</p>

<h1 align="center">Xueue</h1>

<p align="center">
  <b>Kriptografi post-quantum eksperimental, dirancang dari nol, ditulis dengan Go murni.</b><br>
  Hanya pustaka standar Go: tanpa cgo, tanpa assembly, tanpa <code>unsafe</code>, nol dependensi.
</p>

<p align="center">
  <a href="https://github.com/Xyra77/Xueue/actions/workflows/ci.yml"><img src="https://github.com/Xyra77/Xueue/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.24+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisensi-MIT-blue" alt="Lisensi MIT"></a>
  <img src="https://img.shields.io/badge/dependensi-0-success" alt="Nol dependensi">
  <img src="https://img.shields.io/badge/post--quantum-ML--KEM--768%20hybrid-8A2BE2" alt="Post-quantum ML-KEM-768 hybrid">
  <img src="https://img.shields.io/badge/status-eksperimental-red" alt="Status eksperimental">
</p>

<p align="center">
  <a href="#mulai-cepat">Mulai cepat</a> ·
  <a href="#fitur">Fitur</a> ·
  <a href="#pustaka-go">Pustaka Go</a> ·
  <a href="#cara-kerja">Cara kerja</a> ·
  <a href="#status-keamanan">Keamanan</a> ·
  <a href="SPEC.md">Spesifikasi</a> ·
  <a href="REVIEW.md">Untuk reviewer</a> ·
  <a href="CHALLENGE.md">Tantangan</a> ·
  <a href="SECURITY.md">Lapor celah</a> ·
  <a href="nol/">NOL (versi lama)</a>
</p>

> [!WARNING]
> **Eksperimental.** Permutasi dan mode Xueue belum pernah direview atau diserang pihak lain. Jangan dipakai untuk
> melindungi data nyata. X25519, ML-KEM-768, AES-256-GCM, HKDF-SHA-512, dan PBKDF2 berasal dari pustaka standar Go;
> sisanya rancangan sendiri. **Untuk data nyata, pakai XUE3 (`xueue enc -std`)**: keamanannya sepenuhnya bersandar pada
> AES-256-GCM, HKDF-SHA-512, Argon2id, dan ML-KEM-768, dengan XUE-AE2 hanya sebagai lapisan tambahan opsional.

## Fitur

| komponen | isi |
|---|---|
| **XUE3 / XRC3** | **mode standar, disarankan untuk data nyata**: AES-256-GCM, HKDF-SHA-512, Argon2id (RFC 9106), X25519 + ML-KEM-768; lapisan XUE-AE2 opsional (`-std -xue`); ~1 GB/s |
| **XUE-P** | permutasi 512 bit (4 lane x 128 bit), 24 ronde, S-box 4 bit bitsliced |
| **XUE-H / XUE-TH** | hash sponge (digest default 48 byte) dan hash pohon paralel, keduanya `hash.Hash` |
| **XUE-XOF / XUE-MAC** | keluaran sepanjang apa pun; MAC sponge berkunci |
| **XUE-AE / XUE-AE2** | AEAD duplex rate 16 dan 32 byte (kunci 256, nonce 128, tag 256), `cipher.AEAD` |
| **XUE1** | format file utama: paralel di semua core, pivot kunci bertingkat (level 1..5), key commitment, AD banyak bagian |
| **XPW1** | XUE1 dengan password, KDF memory-hard XUE-PWKDF |
| **XRC1** | XUE1 untuk penerima kunci publik: hibrida X25519 + ML-KEM-768, banyak penerima |
| **XUE2** | keamanan tinggi: kaskade XUE-AE2 + AES-256-GCM, padding Padmé, mode siluman, level 1..6 |
| **XRC2** | kunci publik versi keamanan tinggi, badan XUE2 |
| **XCH1** | kanal aman di atas TCP (`xueue serve` / `connect`): handshake X25519 + ML-KEM-768 tanpa sertifikat, sesi tahan putus dan pindah IP |
| **XUE-SIG** | tanda tangan hash-based berstatus (WOTS+ dan pohon Merkle) |
| **XTH1** | ambang k-dari-n: file hanya terbuka bila k penerima bekerja sama (Shamir + X25519/ML-KEM-768); bagian dikirim terenkripsi ke penggabung |
| **XTL1** | kunci-waktu: file baru bisa dibuka setelah sekian jam atau hari komputasi berurutan (puzzle RSW); tidak ada kunci yang bisa mempercepat |
| **XDN1** | bisa disangkal: dua password membuka dua isi berbeda, seluruh file tampak acak, dan tidak bisa dibuktikan ada isi kedua |

Bonus: `xueue doctor` memeriksa swap, hibernasi, enkripsi disk, core dump, dan ptrace di sistemmu; build
`runtime/secret` menghapus semua salinan kunci dari memori (terukur 0 sisa).

## Mulai cepat

Butuh Go 1.24 atau lebih baru.

Unduh biner siap pakai (Linux, Windows, macOS, FreeBSD) dari halaman
[Releases](https://github.com/Xyra77/Xueue/releases). Setiap rilis menyertakan `SHA256SUMS` dan attestation
provenance, jadi Anda bisa memastikan biner dibangun dari kode di repositori ini:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify xueue-v0.1.0-linux-amd64 -R Xyra77/Xueue
```

Atau pasang dengan Go:

```bash
go install github.com/Xyra77/Xueue/cmd/xueue@latest
```

Atau dari sumber:

```bash
git clone https://github.com/Xyra77/Xueue.git
cd Xueue
make test                 # go vet + semua uji, termasuk vektor dari referensi Python
make build-secret         # disarankan di linux/amd64 dan arm64 (tanpa itu: make build)
./xueue selftest
./xueue doctor            # cek kebocoran kunci lewat swap, hibernasi, core dump, ptrace
```

### Enkripsi file

```bash
./xueue keygen -o k.bin                                   # kunci 32 byte (menolak menimpa; -force untuk menimpa)
./xueue enc -std -k k.bin data data.xue3                  # XUE3: mode standar, DISARANKAN untuk data nyata
./xueue enc -std -xue -level 6 -k k.bin data data.xue3    # + lapisan XUE-AE2, pivot tiap potongan, padding
./xueue enc -std -p data data.xue3                        # password lewat Argon2id (64 MiB, t=3, p=4)
./xueue enc -std -to teman.xpk data data.xrc3             # kunci publik X25519 + ML-KEM-768
./xueue dec -k k.bin data.xue3 data                       # semua format dikenali otomatis

./xueue enc -k k.bin data data.xue                        # XUE1 level 3, semua core
./xueue enc -k k.bin -level 5 -ad v1 -ad proyek:a data data.xue   # pivot tiap potongan; -ad diulang = AD banyak bagian
./xueue dec -k k.bin -ad v1 -ad proyek:a data.xue data    # format dikenali otomatis

./xueue enc -secure -k k.bin data data.xue2               # XUE2: kaskade XUE-AE2 + AES-256-GCM
./xueue enc -level 6 -k k.bin data data.xue2              # paranoid: 48 ronde, padding, cek ulang, tanpa core dump
./xueue enc -stealth -pad -k k.bin data data.bin          # siluman: setiap byte terlihat acak, ukuran disamarkan
./xueue dec -stealth -k k.bin data.bin data               # file siluman tidak punya penanda: wajib -stealth
```

### Password dan kunci publik

```bash
./xueue enc -p data data.xpw                              # password lewat prompt tanpa echo; -mem 64 untuk 64 MiB
./xueue dec data.xpw data                                 # atau -pass-file f, atau XUEUE_PASS

./xueue pk-keygen -priv saya.xsk -pub saya.xpk            # bagikan .xpk, simpan .xsk rahasia
./xueue enc -secure -to teman.xpk -to saya.xpk data data.xrc2
./xueue dec -sk saya.xsk data.xrc2 data
```

Password tidak pernah diterima lewat argumen baris perintah, karena argumen terlihat oleh proses lain lewat `ps`.

### Fitur langka: ambang, kunci-waktu, bisa disangkal

Ketiga format ini jarang ada di alat enkripsi file lain (age dan GPG tidak punya). Semuanya memakai XUE3 sebagai isi.

```bash
# XTH1: brankas bersama, butuh 2 dari 3 orang
./xueue enc -threshold 2 -to ani.xpk -to budi.xpk -to cici.xpk wasiat.pdf wasiat.xth
./xueue share -sk ani.xsk -to cici.xpk wasiat.xth ani.xsh      # Ani mengirim bagiannya ke Cici, terenkripsi
./xueue dec -sk cici.xsk -share ani.xsh wasiat.xth wasiat.pdf  # Cici + bagian Ani = 2 dari 3

# XTL1: kapsul waktu, baru terbuka setelah kira-kira 72 jam komputasi
./xueue enc -lock 72h surat.txt surat.xtl
./xueue dec -state kemajuan.bin surat.xtl surat.txt            # Ctrl-C menyimpan kemajuan, jalankan lagi untuk lanjut

# XDN1: password asli membuka isi asli, password umpan membuka isi umpan
./xueue enc -deniable -decoy belanja.txt -capacity 16 rahasia.txt brankas.bin   # kontainer 16 MiB
./xueue dec -deniable brankas.bin isi.txt                      # isi yang keluar tergantung password
```

XTL1 menyimpan 34 titik periksa, jadi puzzle palsu atau rusak ketahuan di 0,02% kerja pertama, dan `enc -lock`
menampilkan perkiraan waktu untuk penyerang yang memakai GMP. XDN1 memakai kelas kontainer (1, 2, 4 ... MiB, atau
`-capacity`), sehingga ukuran file tidak membocorkan panjang isi. XTH1 tetap terbuka walau ada bagian palsu, selama
bagian jujur cukup, dan memberi tahu bagian mana yang palsu.

Batas jujurnya: waktu XTL1 adalah perkiraan (CPU lebih cepat atau perangkat keras khusus membukanya lebih awal, dan
RSA 2048 bit tidak tahan komputer kuantum). Penyangkalan XDN1 gagal bila penyerang punya dua versi file yang sama dari
waktu berbeda, atau bila isi asli butuh kelas kontainer yang lebih besar dari umpan. Penggabung XTH1 akhirnya
mengetahui kunci file. Detail di
[`SPEC.md`](SPEC.md) bagian 17.

### Kanal aman (seperti TLS, tanpa sertifikat)

```bash
./xueue serve -sk server.xsk -listen :7000                # pipa stdin/stdout untuk satu sesi
./xueue connect -pub server.xpk host:7000                 # level 3; -level 6 paling ketat
./xueue fingerprint server.xpk                            # cocokkan sidik jari lewat jalur lain

# tunnel SSH lewat XCH1, hanya klien terdaftar
./xueue serve -sk server.xsk -listen :7000 -forward 127.0.0.1:22 -allow laptop.xpk   # -forward wajib -allow (atau -open)
./xueue connect -pub server.xpk -sk laptop.xsk -listen 127.0.0.1:2222 host:7000
ssh -p 2222 127.0.0.1
```

### Hash, MAC, tanda tangan

```bash
./xueue hash file          ./xueue hash -tree file          ./xueue mac -k k.bin file          ./xueue xof -n 64 file
./xueue sig-keygen -height 10 -priv sk.bin -pub pk.bin
./xueue sign -priv sk.bin file                            # state disimpan (fsync) SEBELUM tanda tangan ditulis
./xueue verify -pub pk.bin -sig file.xuesig file
```

## Pustaka Go

```bash
go get github.com/Xyra77/Xueue
```

```go
import "github.com/Xyra77/Xueue" // nama paket: xueue

opts := &xueue.StreamOptions{Level: 3, AD: [][]byte{[]byte("v1")}}
w, _ := xueue.NewStreamWriter(dst, key, opts); io.Copy(w, src); w.Close()   // Close WAJIB (potongan terakhir)
r, err := xueue.NewStreamReader(src, key, opts)   // xueue.ErrWrongKey bila kunci salah (key commitment)

so := &xueue.SecureOptions{Level: 6, Pad: true, Stealth: true}
sw, _ := xueue.NewSecureWriter(dst, key, so)      // XUE2; juga NewSecurePasswordWriter, NewSecureRecipientWriter
sr, err := xueue.NewSecureReader(src, key, so)

k, _ := xueue.GenerateRecipientKey()              // X25519 + ML-KEM-768
rw, _ := xueue.NewRecipientWriter(dst, []*xueue.RecipientPublicKey{k.Public()}, opts)

ln, _ := xueue.ListenChannel(tcpListener, &xueue.ChannelConfig{ServerKey: k})
ch, _ := xueue.DialChannel("tcp", "host:7000", &xueue.ChannelConfig{ServerPub: k.Public(), Level: 5})
// ch adalah io.ReadWriteCloser yang tetap hidup walau TCP putus atau IP klien berganti

a, _ := xueue.NewAEAD2(key)                       // cipher.AEAD
h := xueue.New(); m, _ := xueue.NewMAC(key, 32); x := xueue.NewXOF()
```

## Cara kerja

Spesifikasi lengkap ada di [`SPEC.md`](SPEC.md). Ringkasnya:

**Permutasi XUE-P.** Setiap ronde: konstanta ke lane 3, S-box 4 bit pada tiap kolom (diff. uniformity 4, linearity 8),
lalu difusi per lane `x ^= rotr(x,s1) ^ rotr(x,s2) ^ rotr(x,s3) ^ rotr(x,s4)`. Hash, MAC, dan AEAD dibangun di atasnya
dengan pola sponge/duplex, keluarga yang sama dengan SHA-3 dan Ascon.

**Pivot kunci.** Kunci enkripsi terus berpindah ke kunci baru yang diturunkan satu arah: level 3 setiap 4 MiB, level 5
dan 6 setiap potongan atau record. Kunci lama dihapus dan tidak bisa diturunkan dari kunci yang aktif.

**Kaskade XUE2.** Setiap potongan dienkripsi `AES-256-GCM(XUE-AE2(...))` dengan kunci dari dua rantai yang terpisah
total (XUE-MAC dan HKDF-SHA-512). Kerahasiaan bertahan selama salah satu lapis aman.

**Kanal XCH1.** Klien mengenkapsulasi ML-KEM-768 dan melakukan X25519 ke kunci server, ditambah X25519 dan ML-KEM-768
efemeral untuk kerahasiaan maju yang tahan kuantum. Bila koneksi putus atau IP berganti, klien menyambung ulang
otomatis (rahasia resume diputar setiap kali) dan data yang belum terkonfirmasi dikirim ulang. Diuji: 24 MiB dua arah
utuh melewati 87 kali putus; record yang diubah, diulang, ditukar, atau dihapus semuanya terdeteksi.

**Tahan kuantum?** Bagian simetris memakai kunci 256 bit, jadi algoritma Grover hanya menurunkannya ke setara 128 bit.
Bagian kunci publik memakai ML-KEM-768 (standar NIST FIPS 203) yang digabung dengan X25519, aman selama salah satunya
aman. Ini kriptografi *post-quantum*, bukan *quantum cryptography* (yang memakai fisika kuantum seperti QKD).

**Diserang AI.** Jaringan saraf gaya Gohr (alat yang sama menembus 7 dari 22 ronde Speck32/64, dan dengan benar
melaporkan "acak" di ronde 8) membedakan XUE-AE2 dari acak sampai ronde 3. Dengan trik kriptanalis, yaitu mengupas
difusi lane ronde terakhir dari keystream tanpa kunci, ronde 4 ikut tertembus (58,6%, 2 juta sampel); ronde 5 tetap
seperti acak, dan uji statistik klasik sepakat di setiap titik. Margin terhadap serangan terbaik kami: 20 dari 24
ronde. Ulangi dengan `make neural`; coba kalahkan lewat [`CHALLENGE.md`](CHALLENGE.md).

**Mode standar XUE3.** Untuk data nyata, Xueue memakai fondasi yang sudah diaudit dunia: AES-256-GCM per potongan
dengan pivot kunci HKDF-SHA-512, Argon2id (RFC 9106, ditulis sendiri dalam Go murni dan dicocokkan dengan implementasi
resmi) untuk password, dan X25519 + ML-KEM-768 dengan penggabung SHA3-256 untuk kunci publik. XUE-AE2 boleh
ditambahkan sebagai lapisan dalam (`-xue`), tetapi tidak pernah menjadi satu-satunya pelindung.

**Kebersihan memori.** Kunci rantai disimpan di memori terkunci di luar heap Go (`mlock`, tidak ikut swap dan core
dump). Dengan `make build-secret`, setiap operasi kunci berjalan di `runtime/secret.Do`; uji pindai memori proses
menemukan **0** sisa kunci untuk XUE1 dan XUE2.

## Status keamanan

| sudah ada | belum ada |
|---|---|
| Batas jalur: 3 ronde >= 14 (diferensial) / >= 13 (linear) S-box aktif lewat SAT; 24 ronde >= 116 | Analisis pihak ketiga |
| Waktu konstan terukur (dudect, 10^6 sampel, semua \|t\| < 3) | Hasil ProVerif pertama yang lolos (model baru akan dijalankan di CI); model simbolik tidak memeriksa ketersediaan atau DoS |
| Serangan kubus nonce: bocor sampai ronde 4, acak dari ronde 5 (margin 19 ronde) | Bukti terhadap clustering/hull |
| Serangan AI (neural distinguisher, dikalibrasi pada Speck32/64) dan differential-linear menyeluruh (semua beda 1 bit, topeng 1 dan 2 bit, sampai 1,3 x 10^8 pasangan per ronde): menembus 4 dari 24 ronde, acak dari ronde 5 | Serangan AI terarah oleh peneliti lain ([`CHALLENGE.md`](CHALLENGE.md)) |
| Model formal ProVerif untuk handshake XCH1 (kerahasiaan maju, pascakuantum, autentikasi, resume), dijalankan di CI | Bukti komputasional (model simbolik menganggap primitif sempurna) |
| Argon2id dan BLAKE2b sendiri cocok dengan vektor RFC 9106 / 7693 dan argon2-cffi | Audit implementasi oleh pihak ketiga |
| Vektor uji Go = referensi Python, bit demi bit, untuk semua format | Analisis memory-hardness formal untuk KDF password |
| Audit rantai serangan tiga putaran: 15 celah dibuktikan dengan PoC lalu ditambal (antara lain replay resume dan pelacakan lintas IP di XCH1, biaya KDF di semua format password, ukuran XDN1 yang membocorkan isi kedua, plaintext ke disk sebelum terautentikasi, tunnel dan forward yang terbuka tanpa sengaja); `govulncheck` di CI | Audit mesin sesi XCH1 oleh pihak ketiga |
| XCH1 diperkuat: sesi terputus tertua digusur saat penuh, batas handshake per IP, anggaran memori total, fuzz mesin sesi dengan record terautentikasi | Referensi Python independen untuk XTH1, XTL1, XDN1 |
| Fuzz 16 target, race detector, big-endian (s390x), interop lintas arsitektur | |

Model ancaman, asumsi, dan 21 pertanyaan terbuka untuk reviewer ada di [`REVIEW.md`](REVIEW.md). Hasil uji dan
pengukuran lengkap di [`RESULTS.txt`](RESULTS.txt). Temuan serangan sangat diterima: buka issue.

## Kecepatan

Xeon 2,1 GHz, 2 vCPU yang dipakai bersama, Go 1.27, file 200 MB termasuk I/O disk. Bisa bergeser ±15%.

| operasi | MB/s |
|---|---|
| enc / dec XUE1 level 3, semua core | 108 / 104 |
| enc XUE3 (mode standar, AES-256-GCM, satu core) | ~1.080 |
| enc XUE3 dengan lapisan XUE-AE2 | ~77 |
| Argon2id default (64 MiB, t=3, p=4) | ~0,2 s |
| enc / dec XUE2 level 4 (kaskade) | 69 / 69 |
| enc / dec XUE2 level 6 (paranoid) | 22 / 40 |
| enc / dec XRC1 (kunci publik) | 111 / 125 |
| hash XUE-H / hash pohon XUE-TH | 35 / 60 |
| kanal XCH1 satu arah, loopback: level 3 / 5 / 6 | ~60 / ~45 / ~31 |

Ukur di mesinmu sendiri dengan `make speed`.

## Struktur repositori

```text
docs/logo.png                         logo
LICENSE                               lisensi MIT
SPEC.md  REVIEW.md  RESULTS.txt       spesifikasi, paket reviewer, hasil ukur
CHALLENGE.md  SECURITY.md  CHANGELOG.md   tantangan kriptanalisis, cara lapor celah, catatan rilis
xue3.go argon2.go                     XUE3/XRC3 mode standar, Argon2id + BLAKE2b (Go murni)
threshold.go timelock.go deniable.go  XTH1 ambang, XTL1 kunci-waktu, XDN1 bisa disangkal
formal/                               model ProVerif handshake XCH1 (make formal)
xueue.go hash.go xof.go aead.go ae2.go    permutasi, hash, XOF, MAC, AEAD
stream.go password.go recipient.go    XUE1, XPW1, XRC1
secure.go secure_recipient.go         XUE2, XRC2
channel_hs.go channel.go              kanal XCH1
tree.go sig.go legacy*.go             hash pohon, tanda tangan, kompatibilitas format NOL lama
burn.go secret_*.go locked*.go        penghapusan memori, runtime/secret, arena terkunci
cmd/xueue                             CLI
cmd/xueueanalyze                      alat serang-diri (waktu konstan, batas jalur, kubus nonce, differential-linear, neural)
tools/                                referensi Python (sumber kebenaran), generator vektor uji, pelatih neural distinguisher
testdata/legacy                       file asli dari versi NOL terakhir
nol/                                  arsip NOL, pendahulu Xueue (modul Go tersendiri)
```

Build dan uji Go tidak butuh Python. Generator vektor butuh `python3` dan paket `cryptography`.

## Riwayat: NOL

Xueue dulu bernama **NOL**. Kode NOL versi terakhir disimpan utuh di folder [`nol/`](nol/), lengkap dengan README,
CLI, referensi Python, dan ujinya, sebagai modul Go tersendiri (`github.com/Xyra77/Xueue/nol`):

```bash
cd nol && go test ./... && go build -o nol ./cmd/nol
```

Ganti nama ke Xueue bersifat total (awalan IV, penanda file, dan label KDF berubah), jadi keluaran Xueue berbeda dari
NOL. File terenkripsi NOL (NOL3, NOL2, NOL1) tetap bisa dibuka: `xueue dec` mengenalinya otomatis dan memakai mode
kompatibel hanya-baca. Ini diuji dengan file asli buatan NOL di [`testdata/legacy`](testdata/legacy).

## Lisensi

[MIT](LICENSE). Perangkat lunak ini diberikan apa adanya, tanpa jaminan apa pun; lihat peringatan di atas.
