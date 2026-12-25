# Spesifikasi Xueue (versi format 1)

Status: **eksperimental**. Dokumen ini ditulis supaya orang lain bisa mengimplementasikan ulang dan menyerang Xueue tanpa
membaca kode Go. Bila dokumen ini dan kode berbeda, **referensi Python di `tools/` adalah sumber kebenaran**
(`xueue_ref.py`, `xueue_stream.py`, `xueue_secure.py`); kode Go diuji bit demi bit terhadapnya lewat vektor uji yang
dibangkitkan (`kat_test.go`, `kat3_test.go`, `kat_secure_test.go`). Model ancaman dan pertanyaan terbuka ada di
`REVIEW.md`.

## 0. Notasi

- `||` gabung byte, `^` XOR, `rotr(x, n)` rotasi kanan 128 bit.
- Lane = bilangan 128 bit. Konversi byte <-> lane selalu **little-endian** (byte 0 = bit 0..7).
- `u32le`, `u64le`, `u64be` = bilangan dengan panjang dan urutan byte itu.
- `uvarint` = varint tanpa tanda gaya Go/protobuf (7 bit per byte, bit tertinggi = lanjut).
- `pad10(d, r)` = `d || 0x80 || 0x00...` sampai panjangnya kelipatan `r` (selalu menambah minimal satu byte).
- `HKDF` = HKDF-SHA-512 (RFC 5869); `HKDF-Expand(prk, info, n)`. `AES-GCM` = AES-256-GCM dengan nonce 12 byte, tag 16.
- Semua perbandingan tag/commitment wajib waktu-konstan.

## 1. Permutasi XUE-P

State 512 bit = 4 lane `x0..x3`. Satu ronde `r` (0-based):

1. `x3 ^= RC[r]`
2. S-box 4-bit pada tiap kolom bit: untuk setiap posisi bit `k` (0..127), masukan
   `v = bit_k(x0) | bit_k(x1)<<1 | bit_k(x2)<<2 | bit_k(x3)<<3`, keluaran `S[v]` ditulis balik dengan urutan bit yang sama.
   `S = [1, 2, 6, 13, 10, 12, 15, 3, 11, 5, 8, 14, 7, 0, 4, 9]`
3. Difusi per lane: `xi ^= rotr(xi,a) ^ rotr(xi,b) ^ rotr(xi,c) ^ rotr(xi,d)` dengan rotasi
   - lane 0: 11, 14, 41, 116
   - lane 1: 13, 84, 96, 105
   - lane 2: 29, 32, 55, 92
   - lane 3: 63, 67, 98, 117

   (nilai `xi` di ruas kanan adalah nilai sebelum langkah 3).

`RC[r] = floor(sqrt(p_r) * 2^128) mod 2^128`, `p_r` = bilangan prima ke-(r+1) (2, 3, 5, ...), yaitu
`isqrt(p_r << 256) & (2^128-1)`. Jumlah ronde default 24; parameter ronde lain (28, 32, 48) dipakai level tinggi.
Permutasi bisa dibalik: S-box bijektif, polinom difusi berbobot ganjil sehingga invertibel di
`GF(2)[w]/(w^128+1)` (invers = `q^127`, lihat `_lin_inv`).

## 2. IV dan pemisahan domain

Setiap mode memulai dengan IV 16 byte di satu lane:

    IV(alg, rate, ronde, p1, p2, p3) = prefix(3) || 0x01 || alg || rate || ronde || p1 || p2 || p3 || 0x00 x 6

`prefix = "XUE"` untuk semua keluaran baru, `"NOL"` hanya untuk membaca format lama. Kode alg:

| alg | byte | mode | p1, p2, p3 |
|---|---|---|---|
| H | 0x48 | hash XUE-H | panjang keluaran, 0, 0 |
| X | 0x58 | XOF XUE-XOF | 0, 0, 0 |
| M | 0x4D | MAC XUE-MAC | panjang keluaran, 32, 0 |
| A | 0x41 | AEAD XUE-AE (rate 16) | 32, 16, 32 |
| B | 0x42 | AEAD XUE-AE2 (rate 32) | 32, 16, 32 |
| T | 0x54 | daun XUE-TH | 48, 0, 0 |
| U | 0x55 | akar XUE-TH | panjang keluaran, 0, 0 |

Label KDF di format file selalu diawali nama format (`"XUE1/..."`, `"XUE2/..."`, `"XRC2/..."`), jadi kunci turunan
antar format tidak pernah sama.

## 3. Sponge: XUE-H, XUE-XOF, XUE-MAC

Rate 16 byte (lane 0), capacity 384 bit.

- **XUE-H(data, n)**, `1 <= n <= 255`, default 48: state `[IV(H,16,R,n,0,0), 0, 0, 0]`; untuk tiap blok 16 byte dari
  `pad10(data,16)`: `x0 ^= blok; P`. Peras: keluarkan `x0`, bila kurang `P` lalu ulangi.
- **XUE-XOF(data, n)**: sama dengan IV `X` (p1=0); keluaran pendek adalah awalan keluaran panjang.
- **XUE-MAC(K, data, n)**, `|K| = 32`: state `[IV(M,16,R,n,32,0), K[0:16], K[16:32], 0]`, lalu `P`, lalu serap
  `pad10(data,16)` seperti hash, lalu peras `n` byte.

`MAC32(K, label || data)` dipakai sebagai KDF di seluruh format (ditulis `xmac(K, label, data)`).

## 4. AEAD duplex

### XUE-AE (rate 16, dipakai format lama dan pesan pendek)
Kunci 32 (`k0 = K[0:16]`, `k1 = K[16:32]`), nonce 16, tag 32.

    s = [IV(A,16,R,32,16,32), k0, k1, nonce]; P; s2 ^= k0; s3 ^= k1
    AD (bila tidak kosong): untuk tiap blok pad10(AD,16): s0 ^= blok; P
    s3 ^= 1
    enkripsi blok penuh: s0 ^= m; keluarkan s0; P
    blok terakhir (0..15 byte, n): s0 ^= m || 0x80 || 0...; keluarkan n byte pertama s0
    tag: s1 ^= k0; s2 ^= k1; P; tag = (s2 ^ k0) || (s3 ^ k1)

Dekripsi blok penuh mengganti `s0` dengan ciphertext. Plaintext tidak dilepas bila tag salah.

### XUE-AE2 (rate 32, capacity 256)
Sama polanya, dengan perbedaan:

    s = [IV(B,32,R,32,16,32), nonce, k0, k1]; P; s2 ^= k0; s3 ^= k1
    AD: blok 32 byte pad10(AD,32): s0 ^= blok[0:16]; s1 ^= blok[16:32]; P
    s3 ^= 1
    data: blok 32 byte di (s0 || s1); blok terakhir 0..31 byte, byte pad 0x80 di posisi n
    tag: s2 ^= k0; s3 ^= k1; P; tag = (s2 ^ k0) || (s3 ^ k1)

Batas pemakaian: nonce tidak boleh berulang untuk kunci yang sama. Format file menjamin ini dengan nonce = nomor
potongan dan kunci per file/per epoch.

## 5. AD banyak bagian

    JoinAD(b_1..b_k) = uvarint(k) || uvarint(|b_1|) || b_1 || ... || uvarint(|b_k|) || b_k

Pengodean bebas awalan (prefix-free), jadi daftar bagian berbeda selalu menghasilkan string berbeda (termasuk `[]`
vs `[""]`).

## 6. Hash pohon XUE-TH

Daun 16 KiB. Data kosong = satu daun kosong. `n = max(1, ceil(L / 16384))`.

    cv_i = sponge(IV(T,16,24,48,0,0), u64le(i) || daun_i, 48)
    akar = sponge(IV(U,16,24,out,0,0), cv_0 || ... || cv_{n-1} || u64le(n) || u64le(L), out)

`sponge` = sponge hash bagian 3 dengan IV yang diberikan.

## 7. Format XUE1 (stream, kunci simetris)

    header (64) = "XUE1" || 0x01 || level || log2c || 0x00 || salt (24) || commit (32)
    h32         = header[0:32]
    K0          = xmac(master, "XUE1/kdf", h32)
    commit      = xmac(K0, "XUE1/commit")
    adDig       = XUE-H(header || JoinAD(AD), 32)
    (interval, R) = level: 1 -> (1024, 24), 2 -> (256, 24), 3 -> (64, 24), 4 -> (16, 28), 5 -> (1, 32)
    log2c       = 10..24 (default 16 = 64 KiB)

Potongan `i = 0..n-1`, `n = max(1, ceil(L / 2^log2c))` (file kosong = satu potongan kosong):

    bila i mod interval == 0:  bila i > 0: K = xmac(K, "XUE1/pivot");   enc = xmac(K, "XUE1/enc")
    nonce_i = u64be(i) || (0x01 bila potongan terakhir, selain itu 0x00) || 0x00 x 7
    ct_i    = XUE-AE2_R(enc, nonce_i, adDig, potongan_i)          (panjang potongan + 32)

Pembaca: tolak bila `commit` tidak cocok (`ErrWrongKey`), tolak potongan terakhir yang hilang (flag terakhir
masuk nonce), tolak data setelah potongan terakhir. Kunci rantai lama dihapus setelah semua potongan pada epoch-nya
selesai.

## 8. XPW1 (password, di atas XUE1)

    header (32) = "XPW1" || 0x01 || mlog || passes || 0x00 || salt (24)
    master      = XUE-PWKDF(password, salt, mlog, passes)        mlog 8..30, passes 1..16
    lalu XUE1 dengan master itu, AD = [header XPW1] + AD pengguna

**XUE-PWKDF** (gaya Argon2i, indeks tidak bergantung password). `m = 2^mlog` blok 64 byte (4 lane):

    h      = XOF("XUE-PWKDF" || u32le(mlog) || u32le(passes) || u32le(|salt|) || salt || u32le(|pw|) || pw, 128)
    B[0], B[1] = h[0:64], h[64:128]
    G(X, Y) = P(X ^ Y) ^ X ^ Y
    putaran p: idx = XOF("XUE-PWKDF/idx" || salt || u32le(p), 4m); r_j = u32le dari idx[4j:4j+4]
      p = 0: untuk j = 2..m-1:  B[j] = G(B[j-1], B[r_j mod j])
      p > 0: untuk j = 0..m-1:  B[j] = G(B[(j-1) mod m], B[r_j mod m]) ^ B[j]
    kunci  = XOF("XUE-PWKDF/out" || B[m-1], 32)

Pembaca menolak `mlog` di atas batas yang diizinkan pemanggil (default 2^24 blok = 1 GiB).

## 9. XRC1 (kunci publik, di atas XUE1)

    header  = "XRC1" || 0x01 || n (1..64) || 0x00 || 0x00 || stanza x n
    stanza  = ep (X25519 efemeral, 32) || ct_mlkem (ML-KEM-768, 1088) || wrap (64)
    kek     = XUE-H("XRC1/kek" || ss_mlkem || ss_x25519 || ep || rx, 32)      rx = publik X25519 penerima
    wrap    = XUE-AE2(kek, nonce 0^16, "XRC1/wrap", kunci file 32)
    badan   = XUE1 dengan master = kunci file, AD = [header XRC1] + AD pengguna

Penerima mencoba setiap stanza. Satu pasangan efemeral per penerima.

## 10. XUE2 (keamanan tinggi)

### 10.1 Header

    H12   = "XUE2" || 0x01 || level || log2c || flags || mlog || passes || 0x00 || 0x00
            flags: bit0 = padding, bit1 = password; mlog/passes = 0 bila bukan password
    salt  = 32 byte acak
    biasa:   file = H12 || salt || commitX || commitS || potongan...
    siluman: file = salt || (H12 || commitX || commitS) ^ mask || potongan...
    level 1..5 = interval dan ronde XUE1; level 6 = (interval 1, ronde 48), padding wajib

### 10.2 Kunci

    master = kunci 32 byte, atau untuk password:
             HKDF(ikm = XUE-PWKDF-id(pw, salt, mlog, passes) || PBKDF2-HMAC-SHA-512(pw, salt, 210000, 32),
                  salt = salt, info = "XUE2/pw" || mlog || passes, 32)
    prk    = HKDF-Extract(salt, master)
    k0x    = xmac(master, "XUE2/kdf", H12 || salt)            rantai Xueue
    k0s    = HKDF-Expand(prk, "XUE2/aes" || H12, 32)          rantai standar (tanpa Xueue)
    commitX= xmac(k0x, "XUE2/commit")
    commitS= HKDF-Expand(prk, "XUE2/commit" || H12, 32)
    mask   = HKDF-Expand(prk, "XUE2/mask", 76)
    hc     = H12 || salt || commitX || commitS                 (selalu bentuk biasa, juga untuk siluman)
    adX    = XUE-H(hc || JoinAD(AD), 32)
    adS    = SHA-512(hc || JoinAD(AD))[0:32]

Master password hanya bergantung pada salt dan parameter KDF (bukan header lain), supaya mode siluman bisa
menurunkannya sebelum header dibuka; header tetap terikat lewat kedua commitment. Dalam mode siluman parameter KDF
tidak tersimpan, jadi pembaca harus diberi `mlog`/`passes` dan menolak bila H12 yang terbuka berbeda.

**XUE-PWKDF-id** sama dengan XUE-PWKDF dengan perbedaan: awalan `"XUE-PWKDF-id"`, satu XOF indeks
`XOF("XUE-PWKDF-id/idx" || salt, 4*(m/2))` hanya untuk `j < m/2` pada putaran 0; selain itu
`r_j = (lane 0 dari B[j-1]) mod 2^32` (bergantung data); keluaran `XOF("XUE-PWKDF-id/out" || B[m-1], 32)`.

### 10.3 Potongan

    bila i mod interval == 0: bila i > 0: kx = xmac(kx, "XUE2/pivot"); ks = HKDF-Expand(ks, "XUE2/pivot", 32)
                              ex = xmac(kx, "XUE2/enc");  es = HKDF-Expand(ks, "XUE2/enc", 32)
    n16 = u64be(i) || last || 0x00 x 7          n12 = u64be(i) || last || 0x00 x 3
    terbingkai_i = u32le(panjang data) || data || 0x00 x pad
    ct_i = AES-GCM(es, n12, adS, XUE-AE2_R(ex, n16, adX, terbingkai_i))        (+48 byte per potongan)

Tata letak bingkai (`frame_layout` di referensi): kapasitas data per potongan `2^log2c - 4`. Tanpa padding: potongan
penuh lalu satu potongan sisa (boleh kosong). Dengan padding: total panjang terbingkai `F` dinaikkan ke
`max(512, Padme(F))`; tambahan diisi dulu ke potongan terakhir sampai `2^log2c`, sisanya potongan isian berpanjang data 0
(masing-masing minimal 4 byte).

`Padme(n)`: `e = floor(log2 n)`, `s = floor(log2 e) + 1`, bulatkan `n` ke atas ke kelipatan `2^(e-s)`.

Pembaca menolak bingkai tidak kanonik: panjang data melebihi bingkai, byte isian bukan nol, atau ada data setelah
potongan yang sudah pendek/berisi isian. Level 6 dan opsi verify: penulis mendekripsi ulang setiap potongan sebelum
menulisnya dan berhenti bila hasilnya beda (deteksi fault).

## 11. XRC2

    kekX = XUE-H("XRC2/kek" || ss_mlkem || ss_x25519 || ep || rx, 32)
    kekS = HKDF(ikm = ss_mlkem || ss_x25519, salt = ep || rx, info = "XRC2/kek", 32)
    wrap = AES-GCM(kekS, 0^12, "XRC2/wrap", XUE-AE2(kekX, 0^16, "XRC2/wrap", kunci file))    (80 byte)
    stanza = ep (32) || ct_mlkem (1088) || wrap (80); header seperti XRC1 dengan magic "XRC2"
    badan  = XUE2 dengan master = kunci file, AD = [header XRC2] + AD pengguna (tanpa siluman)

## 12. XUE-SIG

Tanda tangan hash-based berstatus (WOTS+ w=16, 64+3 rantai, pohon Merkle tinggi 1..16) di atas XUE-H. Normatif:
`sig.go` (belum ada referensi Python). Setiap indeks daun hanya boleh dipakai sekali; state indeks ditulis dan di-fsync
sebelum tanda tangan dilepas.

## 13. Format lama (hanya-baca)

NOL1, NOL2, NOL3 memakai konstruksi yang sama dengan prefix IV `"NOL"` dan label `"NOL3/..."` (NOL3 = XUE1 versi
lama). Hanya untuk kompatibilitas; vektor beku di `legacy_kat_test.go`, `legacy_kat3_test.go`, dan file asli di
`testdata/legacy`.

## 14. Vektor uji

`python3 tools/gen_go.py` membangkitkan ulang vektor dari referensi (termasuk XCH1) (butuh paket `cryptography` untuk AES-GCM). CI
memeriksa bahwa hasilnya identik dengan berkas di repositori. `xueue selftest` memeriksa nilai yang sama dari biner.

## 15. XCH1: kanal aman di atas TCP

Referensi jadwal kunci dan record: `tools/xueue_channel.py` (vektor di `kat_channel_test.go`). Implementasi:
`channel_hs.go` (murni) dan `channel.go` (jaringan, sesi, resume).

### 15.1 Bingkai dan kunci
- Pesan handshake: `u32be(panjang) || pesan`, panjang 8..8192. Setiap pesan diawali
  `hdr(tipe, level, flags) = "XCH1" || 0x01 || tipe || level || flags`. Tipe: 1 klien penuh, 2 server penuh,
  3 klien resume, 4 server resume, 5 konfirmasi klien. Flag bit0 = autentikasi klien.
- Kunci identitas server dan klien = kunci penerima XRC (X25519 + ML-KEM-768, berkas `.xsk`/`.xpk`). Klien harus
  mengetahui `.xpk` server sebelumnya (tidak ada sertifikat; bandingkan sidik jari `xue:` lewat jalur lain).

### 15.2 Status handshake (dua rantai)

    awal:      ck_s = SHA-512("XCH1/ck"), ck_x = XUE-H("XCH1/ck", 32), T = prolog
    mix(x):    ck_s = HKDF-Extract(salt = ck_s, ikm = x);  ck_x = xmac(ck_x, "XCH1/mix", x)
    mixPair(a, b): ck_x memakai a, ck_s memakai b (dipakai untuk rahasia resume)
    derive(l): thS = SHA-512(T), thX = XUE-H(T, 32)
               kx = xmac(ck_x, "XCH1/" || l, thX);  ks = HKDF-Expand(ck_s, "XCH1/" || l || thS, 32)
    seal(l, p): c = AES-GCM(ks, 0^12, thS, XUE-AE2(kx, 0^16, thX, p)); T = T || c
    finish():  c2s = derive("c2s"), s2c = derive("s2c"), rs = derive("res"),
               m3 = hdr(5,0,0) || AES-GCM(ks_m3, 0^12, thS, XUE-AE2(kx_m3, 0^16, thX, kosong))   (dengan derive("m3"))

### 15.3 Handshake penuh (1 RTT + konfirmasi)

    prolog = "XCH1/full" || pub_server (format XKP1, 1224 byte)
    K->S m1 = hdr(1, L, f) || eC (X25519, 32) || ctS (ML-KEM ke kunci server, 1088) || ekE (ML-KEM efemeral, 1184)
              || seal("m1", [pub_klien bila f=1])            setelah T += hdr..ekE; mix(ssS); mix(X25519(eC, S_x))
    S->K m2 = hdr(2, L', f) || eS (32) || ctE (ML-KEM ke ekE, 1088) || [ctC (ML-KEM ke kunci klien, 1088) bila f=1]
              || seal("m2", sid (16 acak))                   setelah T += hdr..ct; mix(X25519(eS, eC)); mix(ssE);
                                                             bila f=1: mix(X25519(eS, C_x)); mix(ssC)
    K->S m3 = finish().m3                                    server membandingkan dengan nilai yang ia hitung

Level: `L' = max(L, MinLevel server)`; klien menolak `L' < L` atau `L' < MinLevel` klien. Level dan flag ada di
transkrip, jadi penurunan oleh penyerang membuat m2/m3 gagal. Autentikasi server: hanya pemegang kunci privat ML-KEM
dan X25519 server yang bisa menurunkan kunci m2. Autentikasi klien (f=1): hanya pemegang kunci klien yang bisa
menurunkan kunci m3. Kerahasiaan maju: `X25519(eS, eC)` dan ML-KEM efemeral (`ekE`) dicampur sebelum kunci data.

### 15.4 Resume (sesi berlanjut setelah koneksi putus)

    prolog = "XCH1/resume" || sid;  mixPair(rs_x, rs_s)
    tiket  = SHA3-256("XCH1/ticket" || rs_x || rs_s)[:16]      (berganti setiap rahasia resume diputar)
    K->S r1 = hdr(3, L, f) || tiket || eC (32) || seal("r1", u64be(byte yang sudah diterima klien))
    S->K r2 = hdr(4, L, f) || eS (32) || seal("r2", u64be(byte yang sudah diterima server))   setelah mix(X25519(eS, eC))
    K->S m3 = finish().m3;  kunci data baru = c2s, s2c;  rahasia resume baru = rs

sid tidak pernah dikirim terbuka. Sampai 0.3.0, r1 membawa sid yang sama pada setiap resume, sehingga pengamat jaringan
bisa menautkan klien lintas IP (celah H). Kini server memetakan tiket rahasia aktif dan tertunda ke sesi; tiket hanya
berulang di antara percobaan yang gagal untuk rahasia yang sama. Header r1 masih memperlihatkan level dan flag
(termasuk apakah klien terautentikasi), yang sama untuk semua sesi berkonfigurasi sama. Klien < 0.4.0 tidak bisa
resume ke server 0.4.0 (handshake penuh tidak berubah).

Rahasia resume diputar pada setiap resume. Klien memakai yang baru setelah mengirim m3; server menyimpannya sebagai
"tertunda" setelah mengirim r2 dan menjadikannya aktif setelah m3 cocok. Server mencoba rahasia aktif lalu yang
tertunda (menutup kasus m3 hilang). Server menerima setiap kunci efemeral eC paling banyak sekali per rahasia resume
(maks. 64 per rahasia); r1 yang sah tetapi sudah pernah dipakai ditolak. Tanpa aturan ini penyerang di jalur bisa
membuang m3 lalu memutar ulang r1 lama sehingga versi tertunda milik klien tertimpa. Slot sesi dipesan secara atomik
saat m1 diterima. Bila server penuh, sesi yang paling lama terputus (menunggu resume) digusur dan pemiliknya mendapat
`ErrSessionEvicted`; bila semua sesi tersambung, klien baru ditolak. Handshake setengah jalan dibatasi secara global
(`MaxHandshakes`, 512) dan per alamat IP (`MaxHandshakesIP`, 32). Buffer data diterima per sesi = `MemoryBudget` /
`MaxSessions`, dibatasi 256 KiB..4 MiB (default 1 MiB untuk 256 MiB / 256 sesi). Setelah resume, setiap sisi mengirim ulang data mulai dari posisi yang dilaporkan
pihak lain; posisi di luar `[dikonfirmasi, terkirim]` adalah pelanggaran protokol.

### 15.5 Record

    level 1..6: (interval pivot dalam record, ronde XUE-AE2) sama dengan XUE2
    per arah: (kx, ks) = c2s atau s2c; record ke-n (n mulai 0, per transport):
      bila n mod interval == 0: bila n > 0: kx = xmac(kx, "XCH1/pivot"); ks = HKDF-Expand(ks, "XCH1/pivot", 32)
                                ex = xmac(kx, "XCH1/enc");  es = HKDF-Expand(ks, "XCH1/enc", 32)
      dalam = tipe (1) || u16be(panjang isi) || isi (<= 16384) || nol            (padding: total Padme(max(len, 64)))
      hdr   = u16be(len(dalam) + 48)
      wire  = hdr || AES-GCM(es, u64be(n)||0^4, hdr, XUE-AE2_R(ex, u64be(n)||0^8, hdr, dalam))

Tipe record: 1 DATA, 2 ACK (`u64be(byte diterima) || flag`, flag 1 = FIN pihak lain sudah diterima), 3 FIN
(`u64be(total byte)`), 4 PING (kosong), 5 BYE (sesi berakhir, tidak ada resume). Record yang gagal dibuka memutus
transport (lalu resume); record terautentikasi yang melanggar aturan (ACK di luar jangkauan, DATA setelah FIN, tipe
tak dikenal, isian bukan nol) mengakhiri sesi.

### 15.6 Aturan sesi
- Satu goroutine penulis per transport; pembaca tidak pernah menulis (ACK diantrikan), sehingga transfer dua arah
  tidak bisa saling mengunci.
- Jendela: maksimal 4 MiB data belum dikonfirmasi (Write memblokir), 4 MiB data belum dibaca aplikasi.
- PING saat diam; transport dianggap mati bila tidak ada record selama 3 x KeepAlive.
- Klien menyambung ulang dengan backoff sampai ResumeTimeout; server menyimpan sesi selama ResumeTimeout.

## 16. XUE3 dan XRC3: mode standar

Referensi: `tools/xueue_std.py` (vektor di `kat_std_test.go`). Semua kerahasiaan dan keaslian dipegang primitif standar;
XUE-AE2 hanya lapisan tambahan opsional di dalam AES-256-GCM.

### 16.1 Primitif

BLAKE2b (RFC 7693) dan Argon2id versi 0x13 (RFC 9106) ditulis sendiri dalam Go murni (`argon2.go`), diuji dengan vektor
resmi kedua RFC dan dengan argon2-cffi untuk jumlah jalur, memori, dan panjang tag yang beragam (termasuk tag > 64 byte
dan memori yang bukan kelipatan 4p). AES-256-GCM, HKDF-SHA-512, SHA-512, SHA3-256, X25519, dan ML-KEM-768 dari pustaka
standar Go.

### 16.2 Format

    h16    = "XUE3" || 0x01 || level || log2c || flags || t || p || mlog || 0x00 x 5
             flags: bit0 padding, bit1 password, bit2 lapisan XUE-AE2; t, p, mlog = 0 bila bukan password
    file   = h16 || salt (32) || commit (32) || potongan...
    master = kunci 32 byte, atau Argon2id(password, salt, t, 2^mlog KiB, p, 32) tanpa secret dan ad
    prk    = HKDF-Extract(salt, master)
    k      = HKDF-Expand(prk, "XUE3/key" || h16, 32)
    commit = HKDF-Expand(prk, "XUE3/commit" || h16, 32)
    kx     = HKDF-Expand(prk, "XUE3/xue" || h16, 32)          hanya bila bit2
    adg    = SHA-512(h16 || salt || commit || JoinAD(AD))[0:32]

Potongan i (level dan interval seperti XUE2, `(interval, ronde)` = 1024/256/64/16/1/1, ronde hanya untuk lapisan XUE):

    bila i mod interval == 0: bila i > 0: k = HKDF-Expand(k, "XUE3/pivot", 32); kx = HKDF-Expand(kx, "XUE3/xpivot", 32)
                              es = HKDF-Expand(k, "XUE3/enc", 32); ex = HKDF-Expand(kx, "XUE3/xenc", 32)
    n12 = u64be(i) || last || 0x00 x 3          n16 = u64be(i) || last || 0x00 x 7
    terbingkai = u32le(panjang data) || data || nol          (tata letak dan Padmé sama dengan XUE2, bagian 10.3)
    ct_i = AES-256-GCM(es, n12, adg, terbingkai)                         tanpa lapisan XUE
         = AES-256-GCM(es, n12, adg, XUE-AE2_R(ex, n16, adg, terbingkai))   dengan lapisan XUE

Semua potongan kecuali yang terakhir berukuran tepat `2^log2c + 16` (+32 dengan lapisan XUE); potongan terakhir
dikenali dari akhir aliran dan ditandai di nonce. Pembaca menolak bingkai tidak kanonik seperti XUE2. Level 6 memaksa
padding dan cek ulang. Pembaca membatasi memori Argon2id yang boleh diminta file (default 1 GiB), putaran t <= 16, dan kerja total t x memori <= 4 x batas memori.

### 16.3 XRC3

    header = "XRC3" || 0x01 || n (1..64) || 0x00 || 0x00 || stanza x n
    stanza = ep (X25519 efemeral, 32) || ct (ML-KEM-768, 1088) || wrap (48)
    kek    = SHA3-256(ss_mlkem || ss_x25519 || ep || pk_x25519_penerima || "XRC3/kek")     (penggabung gaya X-Wing)
    wrap   = AES-256-GCM(kek, 0^12, "XRC3/wrap", kunci file 32)
    badan  = XUE3 dengan master = kunci file, AD = [header XRC3] + AD pengguna

### 16.4 Analisis formal XCH1

`formal/` berisi model simbolik ProVerif untuk bagian 15: handshake penuh (anonim dan dengan autentikasi klien) dan
resume. Kueri: kerahasiaan data yang dikirim dengan kunci sesi, autentikasi server (injektif), autentikasi klien
(injektif), resume hanya diterima dari pemegang rahasia resume (injektif). Dua skenario: kerahasiaan maju (semua kunci
statis bocor setelah sesi) dan pascakuantum (semua rahasia Diffie-Hellman, statis maupun efemeral, dipecahkan; ML-KEM
tidak). Kueri kontrol memastikan model tidak vakum. Batas model: dua rantai kunci digabung menjadi satu, rotasi rahasia
resume dan transmisi ulang tidak dimodelkan, primitif dianggap sempurna.

## 17. Format langka: XTH1, XTL1, XDN1

Ketiganya dibangun di atas XUE3 berkunci: header luar ditulis terbuka, lalu isi XUE3 dengan header luar itu sebagai
AD tambahan, sehingga mengubah satu byte header membuat kunci atau AD tidak cocok. Belum ada referensi Python
independen untuk ketiganya; kebenaran diuji lewat uji bolak-balik, uji serangan, dan fuzz di Go.

### 17.1 XTH1: ambang k-dari-n penerima

    header  = "XTH1" | 1 | n | k | 0                  (2 <= k <= n <= 64)
    stanza  = ep (32) | ct ML-KEM-768 (1088) | AES-256-GCM(kek, 0^12, idx || bagian_idx (32), AD)   (1169 byte)
    kek     = SHA3-256(ssM || ssX || ep || pk_x || "XRC3/kek")              (sama seperti XRC3)
    AD      = "XTH1/wrap" | k | n
    bagian  = Shamir GF(2^8) (polinom AES, x^8+x^4+x^3+x+1) atas kunci file 32 byte, derajat k-1, x = idx = 1..n
    FileID  = SHA3-256("XTH1/id" || header || semua stanza)
    isi     = XUE3 berkunci, kunci = kunci file, AD tambahan = header || semua stanza

Bila penggabung memegang lebih dari k bagian dan sebagian palsu, pembaca mencoba subset k bagian (paling banyak 20000
subset) sampai key commitment XUE3 cocok, lalu melaporkan bagian yang tidak berada pada polinom yang sama. Satu
pemegang jahat tidak bisa lagi memblokir pembukaan selama bagian jujur yang terkumpul >= k (celah F, 0.2.0).

Pemegang membuka stanza miliknya, lalu mengirim bagiannya ke penggabung sebagai file XRC3 biasa berisi
`"XSH1" || FileID || k || n || idx || bagian`. Penggabung menolak bagian dengan FileID, k, atau n yang berbeda dan
indeks ganda; bagian yang nilainya dipalsukan menghasilkan kunci lain dan tertangkap key commitment XUE3. Kurang dari
k bagian tidak memberi informasi apa pun tentang kunci file (sifat Shamir). Penggabung akhirnya mengetahui kunci file;
skema ini membagi kewenangan membuka, bukan menyembunyikan isi dari penggabung.

### 17.2 XTL1: kunci-waktu (Rivest-Shamir-Wagner)

    dasar   = "XTL1" | ver | 0 | 0 | 0 | u64be t | N (256) | x (256)        (528 byte)
    ver 1   = header = dasar                                                   (0.2.0, hanya dibaca)
    ver 2   = header = dasar | K | K x SHA3-256("XTL1/cp" || dasar || u64be c_i || y_{c_i} (256))
    c_i     = t/4096, t/512, t/64, lalu (t/32)*i untuk i = 1..31 (yang 0 < c < t, tanpa duplikat, urut naik)
    N = p*q, p dan q prima acak 1024 bit (crypto/rand), x acak di [2, N-2] dengan gcd(x, N) = 1
    y = x^(2^t) mod N;  pembuat: e = 2^t mod phi(N), y = x^e mod N, lalu p, q, phi, e dihapus
    kunci   = SHA3-256("XTL1/key" || header || y (256 byte big-endian))
    isi     = XUE3 berkunci, AD tambahan = header

Pembuka harus melakukan t kuadrat berurutan modulo N (dalam kelompok 4096 lewat `big.Int.Exp` dengan eksponen 2^4096,
yang memakai Montgomery berassembly: 2,1x lebih cepat dari Mul+Mod, hasil identik). Di setiap c_i nilai antara
dicocokkan dengan hash titik periksa; puzzle palsu (dibuat tanpa phi(N)) atau header rusak ketahuan di t/4096.
Pembuat jahat yang tahu phi(N) tetap bisa membuat titik periksa benar lalu mengenkripsi isi dengan kunci lain;
titik periksa melindungi dari puzzle palsu pihak ketiga dan kerusakan, bukan dari pembuat yang berbohong.

Status penyelesaian disimpan sebagai `"XTS1" || SHA3-256("XTL1/state" || header) || u64be selesai || y` dan ditolak
untuk file lain (celah D, 0.2.0). CLI menaksir waktu sebelum mulai dan menolak di atas `-max-lock` (default 720 jam)
supaya file jahat dengan t = 2^42 tidak menahan proses berbulan-bulan (celah G, 0.2.0). `enc -lock D` mengukur kecepatan kuadrat mesin pembuat selama 1 detik dan memilih t = kecepatan x D.
Keamanan bergantung pada (1) faktorisasi N 2048 bit sulit, (2) kuadrat modulo N tidak bisa diparalelkan secara berarti
(asumsi standar RSW). Waktu buka adalah perkiraan: perangkat lunak atau perangkat keras yang lebih cepat mempercepatnya.
Komputer kuantum skala besar memfaktorkan N, jadi XTL1 tidak pascakuantum.

### 17.3 XDN1: bisa disangkal

    file    = salt (32) || slot0 || slot1,   |slot0| = |slot1| = L = nChunk * (65536 + 16)
    nChunk  = 16 x 2^c (kelas kontainer 1, 2, 4, 8 ... MiB per slot), terkecil yang memuat isi terbesar dan
              kapasitas pilihan (-capacity); dulu ceil(Padme(8 + panjang terbesar) / 65536)
    master  = Argon2id(password, salt, t=3, m=64 MiB, p=4, 32)     (parameter tetap, tidak disimpan)
    k_j     = HKDF-SHA-512(ikm = master, salt = salt, info = "XDN1/slot" || ASCII(j), 32)
    slot_j  = untuk i = 0..nChunk-1: AES-256-GCM(k_j, u64be(i) || 0^4, P_i, "XDN1" || salt || j || u64be nChunk)
    P       = u64be(panjang) || isi || nol sampai nChunk * 65536

Ukuran file di 0.2.0 dihitung dari panjang isi terbesar: setelah password umpan diserahkan, penyerang membaca panjang
umpan, menghitung ukuran yang seharusnya, dan membuktikan ada isi kedua bila berbeda (celah E). Kelas kontainer
menutup ini selama isi asli dan umpan jatuh di kelas yang sama, atau semua file memakai `-capacity` yang sama.
Pembaca mengautentikasi seluruh slot, termasuk potongan padding, dan memeriksa padding bernilai nol.

Isi ditempatkan pada slot acak; slot tanpa isi diisi byte acak dari crypto/rand. Pembaca menurunkan master sekali,
lalu mencoba potongan pertama slot 0 dan slot 1; jawaban "password salah" identik untuk password yang salah dan
untuk slot yang memang kosong. Tidak ada magic atau parameter terlihat, sehingga `DetectFormat` sengaja tidak
mengenalinya.

Batas penyangkalan: (0) waktu buka mengungkap slot mana yang terbuka (slot 0 dicoba lebih dulu), bukan apakah slot lain
berisi; (1) penyerang yang memegang dua versi file yang sama dari waktu berbeda melihat slot "kosong" ikut
berubah; (2) ukuran file mengikuti isi terbesar, jadi umpan yang jauh lebih kecil terlihat janggal; (3) jejak di luar
file (riwayat shell, nama file, berkas sementara) tidak ditangani format ini.
