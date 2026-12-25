<p align="center">
  <a href="../README.md"><img src="../docs/logo.png" alt="Xueue" width="140"></a>
</p>

# NOL (arsip)

> [!NOTE]
> Ini **NOL versi terakhir**, pendahulu [Xueue](../README.md), disimpan apa adanya untuk sejarah dan untuk
> membuktikan kompatibilitas. NOL sudah tidak dikembangkan lagi: semua fitur baru ada di Xueue. File terenkripsi NOL
> (NOL3, NOL2, NOL1) bisa dibuka langsung dengan `xueue dec`. File contoh di
> [`../testdata/legacy`](../testdata/legacy) dibuat dengan kode di folder ini.

Folder ini modul Go tersendiri (`github.com/Xyra77/Xueue/nol`), terpisah dari modul utama:

```bash
cd nol
go test ./...
go build -o nol ./cmd/nol
```

Isi di bawah adalah README asli NOL.

## NOL (Go)

Keluarga primitif simetris eksperimental yang dirancang dari nol, ditulis dengan **Go murni**: hanya pustaka
standar, tanpa cgo, tanpa assembly, tanpa `unsafe`, nol dependensi.

| komponen | isi |
|---|---|
| NOL-P | permutasi 512-bit (4 lane x 128 bit), 24 ronde |
| NOL-H | hash sponge (rate 128, capacity 384, digest default 48 byte), mengimplementasikan `hash.Hash` |
| NOL-AE | AEAD duplex (key 256, nonce 128, tag 256), mengimplementasikan `cipher.AEAD` |
| NOL-XOF | keluaran sepanjang apa pun (sponge NOL-H, IV terpisah), `Write` lalu `Read` |
| NOL-MAC | MAC sponge berkunci (key 256 di capacity, tag 1..255 byte), mengimplementasikan `hash.Hash` |
| NOL-AE2 | AEAD duplex rate 32 byte (capacity 256): 2x data per permutasi dibanding NOL-AE, `cipher.AEAD` |
| **NOL3 stream** | format file utama: paralel di semua core, pivot kunci bertingkat (level 1..5), key commitment, AD banyak bagian |
| NOL2 stream | format stream sebelumnya (STREAM di atas NOL-AE, satu core); tetap bisa dibuat (`-format 2`) dan dibuka |
| NOL-TH | hash pohon paralel (daun 16 KiB), `hash.Hash`; hasil berbeda dari NOL-H |
| NOL-SIG | tanda tangan hash-based berstatus (WOTS+ dan pohon Merkle) di atas NOL-H |

> **EKSPERIMENTAL.** Belum pernah direview atau diserang pihak lain. Jangan dipakai untuk melindungi data nyata.

## Mulai cepat

    go test ./...                     # termasuk vektor uji yang dicocokkan ke implementasi referensi Python
    go build -o nol ./cmd/nol && ./nol selftest
    NOL_EXEC=qemu-s390x GOARCH=s390x go test -exec qemu-s390x ./...   # uji big-endian di Linux (butuh qemu-user)
    go run ./cmd/nolanalyze all       # serang-diri: avalanche, kubus 2^24, bias, birthday, keystream, batas 2 ronde, waktu konstan
    go run ./cmd/nolanalyze ct        # uji waktu konstan gaya dudect saja (dengan kontrol positif)
    go run ./cmd/nolanalyze bound     # batas bawah S-box aktif sampai 24 ronde (DP, ~2 dtk)

    ./nol keygen -o k.bin                            # menolak menimpa file yang sudah ada (-force untuk menimpa)
    ./nol enc -k k.bin -ad v3 -ad nama:elvan data.bin data.enc   # NOL3 level 3, semua core; -ad diulang = AD banyak bagian
    ./nol enc -k k.bin -level 5 data.bin data.enc    # level 5: pivot kunci tiap potongan, 32 ronde
    ./nol dec -k k.bin -ad v3 -ad nama:elvan data.enc data.out   # format dikenali otomatis (NOL3/NOL2/NOL1)
    ./nol dec -k k.bin -min-level 4 data.enc data.out            # tolak file dengan level < 4
    ./nol hash -size 32 file
    ./nol hash -tree file                            # NOL-TH paralel untuk file besar
    ./nol mac -k k.bin file                          # tag 32 byte; -size untuk panjang lain
    ./nol xof -n 64 file                             # -raw untuk byte mentah sepanjang apa pun
    ./nol sig-keygen -height 10 -priv sk.bin -pub pk.bin
    ./nol sign -priv sk.bin file                     # state kunci disimpan SEBELUM tanda tangan ditulis
    ./nol verify -pub pk.bin -sig file.nolsig file

## API

```go
a, _ := nol.NewAEAD(key)                      // key 32 byte
ct := a.Seal(nil, nonce, plaintext, ad)       // nonce 16 byte, JANGAN dipakai ulang dengan key yang sama
pt, err := a.Open(nil, nonce, ct, ad)         // tag salah => err, tidak ada plaintext yang dilepas

h := nol.New(); h.Write(data); sum := h.Sum(nil)   // 48 byte; nol.NewHash(n) untuk panjang lain (1..255)

x := nol.NewXOF(); x.Write(seed); x.Read(out)       // out sepanjang apa pun; Read berturutan = satu keluaran
m, _ := nol.NewMAC(key, 32); m.Write(msg); tag := m.Sum(nil)   // bandingkan tag dengan hmac.Equal

opts := &nol.StreamOptions{Level: 3, AD: [][]byte{[]byte("v3"), []byte("nama:elvan")}}
w, _ := nol.NewStreamWriter3(dst, key, opts); io.Copy(w, src); w.Close()   // Close WAJIB (potongan terakhir)
r, err := nol.NewStreamReader3(src, key, opts)   // err == nol.ErrWrongKey bila key salah (key commitment)
_, err = io.Copy(dst, r)                         // err != nil => buang semua keluaran
a2, _ := nol.NewAEAD2(key)                       // AEAD rate 32, antarmuka sama dengan NewAEAD
th, _ := nol.NewTreeHash(48)                     // hash pohon paralel
ad := nol.JoinAD(part1, part2, part3)            // pengodean AD banyak bagian untuk AEAD mana pun

w2, _ := nol.NewStreamWriter(dst, key, ad); io.Copy(w2, src); w2.Close()   // format lama NOL2

sk, _ := nol.GenerateKey(rand.Reader, 10)     // 2^10 tanda tangan
sig, _ := sk.Sign(msg)                        // simpan sk.MarshalBinary() ke disk SEBELUM sig dilepas
ok := nol.Verify(sk.Public(), msg, sig)
sig, _ = sk.SignReader(f)                     // f io.ReadSeeker (mis. *os.File): memori tetap, dibaca 2x
ok, err := nol.VerifyReader(pub, f, sig)      // sekali baca; err hanya untuk galat baca
```

`NewAEADRounds`, `NewHashRounds`, dan `State.Permute(r)` menerima jumlah ronde sendiri untuk riset ronde-tereduksi.

## Desain ringkas

Ronde: `lane3 ^= RC[r]` lalu S-box 4-bit pada tiap kolom lalu difusi per lane `x ^= rotr(x,s1)^rotr(x,s2)^rotr(x,s3)^rotr(x,s4)`.

S-box dicari sendiri (sampling acak + seleksi): diff. uniformity 4, linearity 8, branch number diferensial 3 dan linear 2, tanpa titik tetap. Satu dari empat koordinat outputnya cuma kuadratik.

Difusi 5 suku (bobot ganjil, jadi selalu bisa dibalik), rotasi beda tiap lane, penuh setelah 3 ronde.

`RC[r]`: 128 bit pecahan akar kuadrat bilangan prima ke-(r+1), aturan yang sama dengan konstanta SHA-2.

Mode AEAD: duplex standar dengan key di awal dan di akhir. Mode sengaja tidak dibuat baru.

Tanpa tabel berindeks rahasia dan tanpa percabangan yang bergantung data rahasia (S-box bitsliced). Diuji dengan `nolanalyze ct` (lihat Status keamanan).

Jalur cepat `permute` (hasil generator): seluruh ronde dengan state di variabel lokal, S-box dan difusi ditulis sebaris tanpa pemanggilan fungsi. Diuji identik bit demi bit dengan definisi per ronde (`TestPermuteFastMatchesRound`).

## NOL3: format file utama

    header (64 byte) = "NOL3" | versi 1 | level | log2 potongan | 0 | salt acak (24) | key commitment (32)
    K0          = NOL-MAC(master, "NOL3/kdf" || header[0:32])         kunci per file
    commitment  = NOL-MAC(K0, "NOL3/commit")                          key salah langsung ditolak (ErrWrongKey)
    adDigest    = NOL-H-256(header || JoinAD(bagian AD...))           biaya tetap berapa pun banyak dan besar AD-nya
    pivot       : setiap PivotEvery potongan, K_{e+1} = NOL-MAC(K_e, "NOL3/pivot"), kunci lama dihapus dari memori
    kunci enc   = NOL-MAC(K_e, "NOL3/enc")
    potongan i  = NOL-AE2(kunci enc epoch i/PivotEvery, nonce = i (uint64 BE) | flag terakhir, adDigest, <= 64 KiB)

| level | pivot kunci setiap | ronde NOL-AE2 | catatan |
|---|---|---|---|
| 1 | 1024 potongan (64 MiB) | 24 | paling cepat |
| 2 | 256 potongan (16 MiB) | 24 | |
| 3 | 64 potongan (4 MiB) | 24 | default |
| 4 | 16 potongan (1 MiB) | 28 | margin ronde tambahan |
| 5 | tiap potongan (64 KiB) | 32 | paling ketat |

**Pivot** mirip pindah alamat server: kunci enkripsi terus berpindah ke kunci baru yang diturunkan satu arah. Bila
memori proses bocor di tengah stream (misalnya dump memori), kunci epoch yang sedang aktif tidak bisa dipakai untuk
menurunkan kunci epoch sebelumnya. **Batasan:** pivot tidak melindungi bila master key yang bocor, karena semua kunci
file bisa diturunkan ulang dari master key dan salt di header. Lindungi master key seperti biasa.

**Level** ditulis di header dan ikut masuk ke KDF. Mengubah level di header membuat commitment tidak cocok, jadi
penyerang tidak bisa menurunkan level diam-diam. Pembaca bisa menuntut level minimum (`MinLevel`, `-min-level`).

**AD banyak bagian:** `-ad` boleh diulang, tiap kemunculan satu bagian. Pengodean tidak ambigu, jadi `["ab","c"]`,
`["a","bc"]`, `["c","ab"]`, dan `["ab","c",""]` semuanya berbeda dan saling menolak. AD harus sama persis saat dekripsi.

**Paralel:** potongan independen dikerjakan di semua core (`Workers`, `-j`). Hasil enkripsi identik berapa pun
jumlah worker, dan kunci tiap potongan diturunkan berurutan sebelum dibagi ke worker.

**Kompatibilitas:** versi baru membuka NOL3, NOL2, dan NOL1. Versi sebelum upgrade ini tidak bisa membuka NOL3;
pakai `-format 2` bila penerima masih memakai versi lama.

## Keamanan operasional tanda tangan (CLI dan pustaka)

`PrivateKey.Sign` aman dipanggil dari banyak goroutine: indeks dipesan di bawah mutex, jadi tidak pernah ada indeks ganda.

`nol sign` mengunci kunci privat dengan file `<sk>.lock` (dibuat eksklusif). Proses `nol sign` kedua pada kunci yang sama
langsung ditolak. Bila proses mati mendadak, lock tertinggal dan sign berikutnya menolak (gagal-aman): pastikan tidak
ada `nol sign` lain yang jalan, lalu hapus file lock itu.

State kunci ditulis ke file sementara bernama acak (izin 0600 sejak dibuat), di-fsync, di-rename, lalu direktorinya
di-fsync, baru setelah itu tanda tangan ditulis. Crash di titik mana pun tidak membuat indeks terpakai ulang.

`nol sign` dan `nol verify` membaca file secara streaming (memori ~13 MB berapa pun ukuran file). Pesan dari stdin
pada `sign` tetap dibaca ke memori karena perlu dibaca dua kali.

`keygen -o` dan `sig-keygen` menolak menimpa file yang sudah ada kecuali diberi `-force`.

Tetap berlaku: jangan menyalin file kunci privat ke mesin lain lalu menandatangani dari dua tempat. Lock hanya
melindungi satu file di satu sistem file.

## Format file CLI (NOL2, streaming)

    header (16 byte)  = "NOL2" | log2 ukuran potongan (16 = 64 KiB) | prefix nonce acak 11 byte
    potongan ke-i     = NOL-AE.Seal(nonce_i, <= 64 KiB plaintext, AD)
    nonce_i           = prefix | i (uint32 big-endian) | 1 bila potongan terakhir, 0 bila bukan
    AD                = header | teks -ad

Format ini juga tersedia di pustaka (`NewStreamWriter` / `NewStreamReader`). Konstruksi STREAM (Hoang dkk. 2015): nomor urut mencegah tukar/ulang potongan, flag terakhir mencegah pemotongan dan
penambahan, header ikut diautentikasi. Dekripsi ke file menulis ke file sementara dan baru di-rename setelah potongan
terakhir lolos, jadi file tujuan tidak pernah berisi data belum terverifikasi. Dekripsi ke stdout (`-`) mengeluarkan
potongan yang masing-masing sudah lolos verifikasi; bila gagal di tengah, kode keluar 1 dan keluaran harus dibuang.
File format lama NOL1 tetap bisa didekripsi.

## Status keamanan

**Terbukti**

Permutasi bisa dibalik (konstruksi dan uji).

Jalur diferensial maupun linear 2 ronde punya >= 6 S-box aktif (probabilitas <= 2^-12, |korelasi| <= 2^-6). Enumerasi lengkap di `nolanalyze branch`, dan dicocokkan dengan solver SAT di `tools/analyze.py`.

Jalur diferensial 3 ronde punya >= 14 S-box aktif, jalur linear 3 ronde >= 13 (solver SAT membuktikan UNSAT untuk 13 dan 12, `tools/bound3.py`, log di `RESULTS.txt`). Belum disertai sertifikat DRAT yang diperiksa terpisah.

Batas jalur sampai 24 ronde lewat DP atas bobot lane (`nolanalyze bound`): >= 5r - 4 S-box aktif untuk r >= 2, jadi 24 ronde >= 116, baik diferensial maupun linear. DP-nya memakai relaksasi yang sah (kolom antar-lane boleh berimpit sempurna), tabel lane eksak dari enumerasi dan dicek dua arah. Tabel bobot 6 (`-k 6`) memberi angka yang sama, jadi yang membatasi adalah relaksasinya, bukan ukuran tabel.

Gabungan (diambil yang terbesar): 24 ronde >= 116 S-box aktif (DP) vs >= 112 / >= 104 (8 jendela SAT 3 ronde). Jadi jalur diferensial tunggal terbaik prob <= 2^-232, jalur linear tunggal |korelasi| <= 2^-116. Ini batas jalur tunggal dengan asumsi Markov, bukan bukti terhadap clustering/hull atau serangan lain.

**Terukur** (lihat `RESULTS.txt`)

**Baru:** uji waktu konstan gaya dudect (`nolanalyze ct`, 10^6 pengukuran per target): permutasi, seal (key dan plaintext), open (posisi byte tag salah), dan hash semuanya |t| < 2.5, jauh di bawah ambang 4.5. Kontrol positif yang sengaja bocor terdeteksi dengan |t| ribuan, jadi alat ukurnya peka. Disassembly `permute` juga tidak punya lompatan yang bergantung data. Lolos uji ini artinya tidak ada beda waktu yang terlihat di mesin ini, bukan bukti formal waktu konstan di semua CPU.

Avalanche ideal sejak ronde 4. Distinguisher kubus 2^26 hidup sampai ronde 4 dan hilang di ronde 5. Bias input terstruktur hilang sejak ronde 4.

Tabrakan hash 32 bit, 4 MB keystream, dan statistik byte konsisten dengan acak.

24 ronde = margin sekitar 5-6 kali lipat dari ronde tempat distinguisher terakhir masih ada.

**Belum terbukti**

Minimum eksak jalur 3 ronde: terbukti >= 14 / >= 13, sementara jalur terbaik yang ditemukan punya 30 / 25. Celahnya masih lebar. Batas 4 ronde ke atas hanya dari penjumlahan jendela, bukan pencarian langsung.

Tidak ada analisis pihak ketiga. "Tahan kuantum" cuma target desain: pencarian key sekitar 2^128 lewat Grover (model Q1: query klasik, komputasi kuantum).

NOL-SIG berstatus: memakai ulang satu indeks daun mematahkan keamanan. Keamanannya hanya sebaik NOL-H.

## Kecepatan NOL3 (Xeon 2.1 GHz, 2 vCPU, Go 1.27)

CLI pada file 200 MB, termasuk baca/tulis disk: NOL2 29.8 MB/s; NOL3 level 3 `-j 1` 56 MB/s (1.9x), semua core 80 MB/s
(2.7x); level 5 semua core 64 MB/s (2.1x). Dekripsi NOL3 80 MB/s. `hash -tree` 45 MB/s vs NOL-H 30 MB/s. Memori ~13 MB.

Dari mana: NOL-AE2 memproses 32 byte per permutasi (2x per core), lalu potongan dibagi ke semua core. Mesin uji ini
hanya naik ~1.6-1.7x dari 1 ke 2 core (diukur dengan permutasi murni, tanpa kode NOL3), jadi angka 2 vCPU di atas sudah
di batas mesin. Perkiraan, belum diukur: di laptop 6-8 core fisik NOL3 sekitar 10-14x NOL2. Ukur sendiri dengan
`go test -run xxx -bench 'Stream3|Stream2' .`

## Performa (Xeon 2.1 GHz, 1 core per operasi, Go 1.27)

permutasi 24 ronde 434-457 ns (jalur cepat; ~10-12% lebih cepat dari jalur per ronde di mesin yang sama), hash 32-34 MB/s,
seal 32 MB/s, open 35 MB/s, XOF 37 MB/s, MAC 36 MB/s. CLI enc/dec streaming sekitar 30 MB/s dengan memori ~13 MB berapa pun ukuran file. NOL-SIG: sign 3.5 ms,
verify 1.8 ms, keygen tinggi 6 = 115 ms di 2 core (paralel otomatis), ukuran tanda tangan 2180 + 32 x tinggi byte.

## Struktur

    nol.go hash.go aead.go sig.go     pustaka (tulis tangan)
    xof.go stream.go                  NOL-XOF, NOL-MAC, stream NOL2
    ae2.go stream3.go tree.go         NOL-AE2, stream NOL3 (pivot, commitment, paralel), NOL-TH
    example_test.go                   contoh yang muncul di go doc (dan ikut diuji)
    Makefile .github/workflows/ci.yml target umum; CI: gofmt, vet, test, -race, fuzz, kode generator sinkron, cross-build
    perm_gen.go kat_test.go           HASIL GENERATOR dari referensi Python (S-box bitsliced, jalur cepat permute, konstanta, vektor uji)
    nol_test.go sig_test.go           uji, fuzz, benchmark
    cmd/nol                           CLI
    cmd/nolanalyze                    alat serang-diri (Go); ct.go: uji waktu konstan; bound.go: batas jalur lewat DP
    tools/nol.py                      implementasi referensi Python (sumber kebenaran)
    tools/nol3.py                     referensi Python untuk NOL-AE2, JoinAD, NOL3, NOL-TH
    tools/gen_go.py                   membangkitkan ulang perm_gen.go, kat_test.go, kat3_test.go (hasilnya identik)
    tools/analyze.py                  harness Python: pencarian jalur lewat SAT (butuh numpy dan python-sat)
    tools/bound3.py                   bukti batas bawah jalur r ronde dari bawah ke atas (SAT, tiap UNSAT = batas terbukti)
    RESULTS.txt                       hasil uji, benchmark, dan analisis skala besar

Build dan uji Go tidak butuh Python. Python hanya dipakai untuk membangkitkan kode dari referensi dan untuk bukti SAT.
