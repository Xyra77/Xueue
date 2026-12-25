# Kebijakan keamanan

Xueue adalah proyek kriptografi **eksperimental**. Laporan celah, serangan, dan hasil kriptanalisis sangat diterima,
termasuk serangan pada versi ronde-tereduksi (lihat [`CHALLENGE.md`](CHALLENGE.md)).

## Melaporkan celah

Untuk celah yang bisa membahayakan pengguna (bug implementasi, kebocoran kunci, cara melewati autentikasi, kesalahan
format atau protokol), **jangan buka issue publik**. Laporkan secara privat lewat tab **Security** di repositori ini,
tombol **Report a vulnerability** (GitHub Private Vulnerability Reporting). Sertakan versi atau commit, langkah atau
kode untuk mengulang, dan dampak yang Anda perkirakan.

Hasil kriptanalisis murni pada XUE-P atau XUE-AE2 (distinguisher, serangan ronde-tereduksi) boleh langsung dibuka
sebagai issue atau pull request ke `RESULTS.txt`; itu bukan rahasia, itu kontribusi.

## Yang terjadi setelah melapor

| tahap | target |
|---|---|
| konfirmasi laporan diterima | 7 hari |
| penilaian awal dan rencana | 14 hari |
| perbaikan dan rilis | secepat mungkin, tergantung tingkat keparahan |
| pengumuman publik | setelah perbaikan dirilis, atau 90 hari setelah laporan, mana yang lebih dulu |

Pelapor dicantumkan di catatan rilis dan `RESULTS.txt`, kecuali minta tidak disebut. Proyek ini dikelola satu orang
tanpa dana, jadi tidak ada hadiah uang.

## Versi yang didukung

Hanya rilis terbaru dan cabang `main`. Format file lama (NOL, XUE1, XUE2) tetap bisa dibuka, tetapi perbaikan keamanan
pada fitur baru hanya masuk ke rilis berikutnya.

## Rantai pasok

Pustaka dan CLI Xueue tidak punya dependensi di luar pustaka standar Go, sehingga yang kamu unduh hanya kode repo ini.
Alat pihak ketiga hanya dipakai di CI untuk analisis (ProVerif untuk model formal, `govulncheck` dari tim Go) dan
tidak pernah masuk ke biner. Semua job CI memakai token GitHub hanya-baca. ProVerif dipasang dengan versi tetap dari
opam-repository yang dikunci ke satu commit, dan checksum sha256 tarball-nya dicocokkan. Biner rilis dibangun di workflow
terpisah dari kode sumber, disertai `SHA256SUMS` dan attestation yang bisa dicek dengan `gh attestation verify`.

## Batas yang sudah diketahui

Kelemahan yang sudah didokumentasikan di [`REVIEW.md`](REVIEW.md) bagian 2 dan 8 (misalnya identitas klien XCH1 yang
bisa terbuka bila kunci server bocor kemudian) tidak perlu dilaporkan ulang, kecuali Anda menemukan dampak yang lebih
besar dari yang tertulis. Untuk data nyata, pakai format XUE3 (`xueue enc -std`), yang keamanannya bersandar pada
AES-256-GCM, HKDF-SHA-512, Argon2id, dan ML-KEM-768.
