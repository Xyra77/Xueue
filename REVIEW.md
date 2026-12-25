# Paket untuk reviewer

Terima kasih sudah mau melihat. Xueue adalah proyek eksperimental satu orang: permutasi dan mode dirancang sendiri,
belum pernah dianalisis pihak ketiga. Tujuan dokumen ini: memberi tahu **apa yang diklaim, apa yang tidak, dan di mana
saya paling ragu**, supaya waktu Anda dipakai di tempat yang paling berguna. Spesifikasi lengkap: `SPEC.md`.

## 1. Rekomendasi pemakaian saat ini

- Data sungguhan: pakai alat yang sudah diaudit (age, GnuPG, libsodium). Bila tetap ingin Xueue, pakai **XUE2**
  (`-secure`): kerahasiaannya bertahan selama AES-256-GCM aman, terlepas dari nasib XUE-P.
- XUE1/XPW1/XRC1 bergantung sepenuhnya pada XUE-P. Anggap sebagai objek penelitian.
- Kanal sungguhan: pakai TLS 1.3 (Go 1.24+ sudah memakai X25519MLKEM768 secara default), WireGuard, atau SSH. XCH1
  adalah eksperimen; kaskade AES-GCM-nya menjaga kerahasiaan record walau XUE-P lemah, tetapi protokolnya sendiri baru.

## 2. Model ancaman

**Penyerang yang dicakup**

| penyerang | kemampuan | klaim |
|---|---|---|
| Pasif | membaca file terenkripsi | kerahasiaan (IND-CPA) per file |
| Aktif atas file | mengubah, memotong, menyusun ulang, menukar potongan antar file, mengganti header | ditolak (INT-CTXT); tidak ada plaintext dilepas dari potongan yang gagal |
| Kunci salah / file dari kunci lain | mencoba membuka dengan kunci berbeda | ditolak di header (key commitment); tidak ada dua kunci yang membuka file yang sama dengan isi berbeda (committing) |
| Penebak password offline | GPU/ASIC, salt diketahui | biaya per tebakan = XUE-PWKDF(-id) + (XUE2) PBKDF2 210000 iterasi |
| Pengamat ukuran (XUE2 `-pad`) | melihat panjang file | hanya O(log log n) bit dari panjang bocor |
| Pengenal format (XUE2 `-stealth`) | mencari penanda/struktur | file tak bisa dibedakan dari acak tanpa kunci |
| Kebocoran memori sesaat (pivot) | membaca kunci yang sedang aktif di tengah stream | kunci epoch sebelumnya tidak bisa diturunkan (satu arah) |
| Penyerang kuantum | Grover terhadap kunci simetris, Shor terhadap X25519 | 2^128 untuk kunci 256 bit; XRC aman bila ML-KEM-768 aman |
| Fault (XUE2 level 6 / `-verify`) | membalik bit saat enkripsi | potongan rusak tidak pernah ditulis |

**Di luar cakupan**
- Penyerang yang menguasai mesin saat enkripsi berjalan (root, malware, debugger dengan izin): kunci master bisa dibaca
  langsung. Pivot hanya membatasi kebocoran *sesaat*, bukan kompromi penuh.
- Master key bocor: semua kunci per file bisa diturunkan ulang dari master + salt di header.
- Kanal samping fisik (daya, EM), Rowhammer, cold-boot. Waktu konstan hanya diukur secara statistik di x86-64.
- Panjang AD dan jumlah bagian AD tidak dirahasiakan dari pemegang kunci; AD tidak dienkripsi (tidak disimpan di file).
- Metadata sistem file (nama, waktu) dan ukuran file tanpa `-pad`.
- XUE-SIG dipakai dari dua salinan kunci privat (pemakaian ulang indeks).

### Kanal XCH1 (`xueue serve` / `connect`)

| penyerang | kemampuan | klaim |
|---|---|---|
| Penyadap jaringan | merekam semua lalu lintas | kerahasiaan; kerahasiaan maju (X25519 + ML-KEM-768 efemeral) |
| Penyadap kuantum masa depan | merekam sekarang, memecah X25519 nanti | handshake penuh tetap aman selama ML-KEM-768 aman |
| MITM aktif | mengubah, mengulang, menukar, menghapus, menyisipkan record | terdeteksi; transport diputus, sesi tersambung ulang dan data dikirim ulang (diuji keempatnya) |
| Server palsu | menjawab handshake tanpa kunci privat server | ditolak (`ErrServerKey`), sebelum data apa pun dikirim |
| Klien tidak terdaftar (`-allow`) | mencoba handshake | ditolak tanpa penjelasan (`ErrHandshakeRejected`) |
| Penurunan level | mengubah level di handshake | terikat di transkrip; server tidak bisa menurunkan level permintaan klien |
| Replay resume | memutar ulang pesan resume lama | ditolak: rahasia resume diputar tiap kali (diuji) |
| Pemutus koneksi / pindah IP | memutus TCP berkali-kali, mengganti alamat klien | sesi dan data utuh; batas: ResumeTimeout |

Batas kanal yang perlu diketahui:
- Identitas klien (kunci publiknya) di m1 hanya dilindungi oleh kunci statis server: bila kunci privat server bocor
  di kemudian hari, identitas klien sesi lama bisa dibuka (seperti pola Noise IK). Data sesi tetap aman (kerahasiaan maju).
- Resume hanya memakai X25519 efemeral. Kerahasiaan sesi yang di-resume terhadap penyerang kuantum bergantung pada
  rahasia resume (diturunkan dari handshake hibrida) tetap rahasia di kedua ujung.
- Panjang record (dan dengan itu pola lalu lintas) terlihat, kecuali `-pad`/level 6 yang membulatkan ke ember Padmé.
- Penyerang di jalur bisa memaksa sambung ulang terus-menerus (DoS), sama seperti ia bisa memutus TCP biasa.
- Tidak ada perlindungan terhadap kunci server yang dicuri (tidak ada pencabutan). Ganti kunci dan bagikan `.xpk` baru.

## 3. Asumsi

1. XUE-P 24 ronde berperilaku seperti permutasi acak untuk penyerang dengan < 2^128 kerja (asumsi utama, belum teruji pihak lain).
2. Mode duplex/sponge standar aman dengan capacity 384 (sponge, AE) dan 256 (AE2) bit.
3. XUE2: AES-256-GCM dan HKDF-SHA-512 standar; kunci kedua lapis datang dari rantai yang terpisah, sehingga patahnya
   satu lapis tidak memberi informasi tentang kunci lapis lain (diuji, bukan dibuktikan).
4. `crypto/rand` (getrandom) menghasilkan salt dan kunci yang tidak bisa ditebak.

## 4. Bukti dan pengukuran yang sudah ada

Detail dan cara mengulang ada di `RESULTS.txt` dan `cmd/xueueanalyze`.

- Jalur diferensial/linear: 2 ronde >= 6 S-box aktif (enumerasi lengkap); 3 ronde >= 14 (diff) / >= 13 (lin) lewat
  SAT (UNSAT di bawahnya, tanpa sertifikat DRAT terpisah); 24 ronde >= 116 lewat DP berbobot lane.
- Kubus nonce pilihan: keystream pertama XUE-AE dan XUE-AE2 bocor sampai ronde 4, acak mulai ronde 5 (kubus 2^20).
- Avalanche penuh sejak ronde 4.
- Waktu konstan gaya dudect, 10^6 sampel: semua |t| < 3 (ambang 4,5), kontrol positif terdeteksi.
- Interop: Go vs Python untuk semua format; Go lintas arsitektur (amd64, 386, arm, arm64, s390x big-endian, ppc64).
- Fuzz 7 target pada parser dan dekriptor.

## 5. Pertanyaan yang paling ingin saya dengar jawabannya

**Permutasi**
1. Difusi hanya terjadi dalam lane (rotasi per lane) dan antar lane hanya lewat S-box kolom. Apakah ada subruang
   invarian atau struktur "kolom" yang bertahan banyak ronde? (Mirip pertanyaan untuk Xoodoo/Ascon, tapi difusi di sini lebih lemah antar lane.)
2. Konstanta hanya disuntikkan ke lane 3. Apakah ada simetri rotasi yang tidak dipatahkan cukup cepat
   (slide/rotational, invariant subspace)?
3. Batas 116 S-box aktif adalah batas jalur tunggal. Seberapa besar efek clustering/hull untuk struktur ini?
4. Serangan aljabar: S-box berderajat 3; berapa ronde sampai derajat penuh di arah maju dan mundur (inside-out)?

**Mode**
5. XUE-AE2 menaruh nonce di lane 1, yang juga bagian rate. Apakah ada masalah dibanding menaruh nonce di capacity
   (state awal: rate = IV || nonce, capacity = kunci)? Kunci di-XOR lagi ke capacity setelah P pertama.
6. Tag diambil dari lane 2..3 (capacity) setelah satu P, di-XOR kunci. Cukupkah untuk 256-bit tag dengan capacity 256 bit di AE2?
7. Key commitment XUE1 = MAC(K0, label) di header. Apakah konstruksi ini cukup untuk CMT-4 (komit ke seluruh header, AD, dan pesan)?
   Saya kira hanya CMT-1 (komit ke kunci); AD terikat lewat tag tiap potongan.

**XUE2**
8. Siluman: mask header = HKDF(master, salt). Pada mode password tanpa parameter tersimpan, apakah ada cara membedakan
   file siluman dari acak lewat perilaku pembaca (oracle waktu dari KDF)? Saya anggap pembaca bukan oracle.
9. Padding Padmé di dalam ciphertext dan diperiksa kanonik. Apakah urutan pemeriksaan (panjang bingkai, isian nol,
   potongan setelah isian) membuka oracle yang tidak diinginkan?
10. Dua rantai pivot (XUE-MAC dan HKDF-Expand berantai tanpa salt baru). Apakah HKDF-Expand(ks, "pivot") berantai punya kelemahan yang dikenal?

**Password**
11. XUE-PWKDF-id meniru struktur Argon2id dengan G berbasis XUE-P (bukan BLAKE2b dengan perkalian). Apakah hilangnya
    perkalian 32x32 membuat ASIC jauh lebih murah? Apakah tata letak indeks (separuh putaran pertama independen) sudah benar?

**XCH1**
12. Jadwal kunci menjaga dua rantai terpisah (XUE-MAC dan HKDF) yang menyerap rahasia yang sama. Apakah ada cara
    agar kebocoran satu rantai membantu menebak yang lain, mengingat keduanya memakai transkrip yang sama?
13. Konfirmasi m3 dihitung sebelum m3 masuk transkrip, dan kunci data diturunkan dari transkrip yang sama. Apakah
    ini memberi celah (mis. kunci data dipakai server sebelum ia memeriksa m3)? Di implementasi: server tidak
    mengirim data sebelum m3 cocok.
14. Mekanisme rahasia resume "aktif + tertunda": apakah ada urutan pesan yang membuat penyerang bisa memakai rahasia
    tertunda yang tidak pernah dikonfirmasi?

**Implementasi**
15. Penghapusan kunci di Go (lihat bagian 6). Apakah ada jalur di mana kunci tersalin ke heap tanpa terhapus yang
    tidak tertangkap uji pindai memori?

## 6. Penghapusan kunci dari memori: apa yang dijamin dan apa yang tidak

Uji `memscan_test.go` menjalankan proses anak yang mengenkripsi dengan kunci yang diketahui, menunggu di titik setelah
semua kunci seharusnya dihapus, lalu memindai seluruh `/proc/<pid>/mem` (~80 MiB) mencari setiap kunci dan kunci
turunannya (33 target untuk XUE1, 67 untuk XUE2). Hasil di mesin uji (linux/amd64, Go 1.27):

| build | XUE1 | XUE2 |
|---|---|---|
| awal (upgrade 6) | 0 | 33-34 salinan |
| + perbaikan sumber salinan + `prepareStack`/`burnStack` + arena terkunci | 0 | 22-27 (status internal AES-GCM dan HMAC/HKDF di pustaka standar) |
| `GOEXPERIMENT=runtimesecret` | **0** | **0** |

Mekanisme yang dipakai:
- Semua kunci turunan, status AEAD, dan tabel KDF dihapus eksplisit setelah dipakai.
- Literal komposit untuk state dihindari (Go menyimpannya sebagai temporer di stack yang tidak terhapus).
- `prepareStack` memperbesar stack goroutine sebelum kunci dimuat (pertumbuhan stack menyalin isi lama ke tempat baru
  tanpa menghapus yang lama); `burnStack` menimpa 8 KiB stack setelah fungsi kripto selesai.
- Kunci rantai (pivot) disimpan di **arena terkunci di luar heap Go**: `mmap` + `mlock` (tidak pernah masuk swap) +
  `MADV_DONTDUMP` (tidak ikut core dump) + `MADV_WIPEONFORK` (anak hasil fork mendapat nol). GC tidak pernah memindahkan
  atau menyalin memori ini. Di luar Linux atau bila mlock gagal, kunci rantai kembali ke heap biasa.
- Build `runtimesecret`: setiap operasi kunci berjalan di dalam `runtime/secret.Do`, yang menghapus register, stack, dan
  alokasi heap dari fungsi itu (termasuk milik pustaka standar) setelah selesai.

Yang **tidak** dijamin, bahkan dengan semua itu:
- Master key dan password yang dipegang pemanggil (CLI menghapusnya, tapi pustaka tidak bisa menghapus milik Anda).
- Build biasa: status internal AES (`crypto/aes`, `crypto/cipher`) dan HMAC di pustaka standar tidak bisa dihapus dari luar.
- `runtime/secret` masih eksperimen Go dan hanya penuh di linux/amd64 dan linux/arm64. Platform lain: no-op.
- Halaman yang sudah terlanjur ke swap atau hibernasi sebelum dikunci, salinan oleh hypervisor (snapshot VM), dan
  kompresi memori oleh kernel. `xueue doctor` memeriksa swap, hibernasi, enkripsi disk, core dump, dan ptrace.
- Uji pindai hanya mencari salinan utuh 32 byte; potongan sebagian atau bentuk tertransformasi (mis. jadwal kunci AES)
  tidak terdeteksi.

## 7. Cara mengulang

    make test race be fuzz          # uji fungsional, race, big-endian (qemu), fuzz
    make test-secret memscan        # build runtimesecret + pindai memori kedua build
    make gen && git diff --exit-code    # vektor Go = referensi Python
    make analyze bound ct           # analisis jalur, DP bound, waktu konstan
    go run ./cmd/xueueanalyze -ncd 5 noncecube   # serangan kubus nonce, ubah ronde

Versi ronde-tereduksi: semua fungsi di `tools/xueue_ref.py` menerima parameter `rounds`; tantangan yang menarik adalah
distinguisher atau pemulihan kunci untuk XUE-AE2 dengan 6..8 ronde.

## 8. Kelemahan yang sudah saya ketahui

- XCH1 belum dianalisis formal (mis. dengan ProVerif/Tamarin). Pola handshake meniru KEMTLS/Noise, bukan salinan pola yang sudah dibuktikan.

- Difusi antar lane lemah per ronde (hanya lewat S-box); margin bergantung pada jumlah ronde.
- Tidak ada sertifikat formal (DRAT) untuk batas SAT 3 ronde; minimum eksak 3 ronde belum diketahui (14..30 / 13..25).
- XUE-PWKDF (XPW1) memakai indeks independen saja (gaya Argon2i): rentan trade-off waktu-memori pada putaran sedikit. XUE2 memakai varian -id.
- XUE-SIG berstatus; menyalin kunci privat mematahkan keamanan. Tidak ada referensi Python untuk SIG.
- Mode siluman tidak tersedia untuk kunci publik (tidak ada Elligator di pustaka standar Go).
- Ukuran file tanpa `-pad` bocor persis; jumlah potongan dan level terlihat di header (kecuali siluman).
