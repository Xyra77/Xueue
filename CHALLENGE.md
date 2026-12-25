# Tantangan kriptanalisis Xueue

XUE-P dan XUE-AE2 dirancang sendiri dan belum pernah diserang pihak ketiga. Cara tercepat untuk tahu seberapa kuat
(atau lemah) keduanya adalah mengundang orang menyerangnya. Tantangan ini terbuka untuk siapa saja, termasuk serangan
berbantuan AI.

Semua serangan pada versi **ronde-tereduksi** sah dan berguna: itulah cara standar mengukur margin keamanan sebuah
cipher. Versi penuh memakai 24 ronde.

## Target

| tingkat | target | status |
|---|---|---|
| 1 | Distinguisher XUE-AE2 **5 ronde** (nonce pilihan, keystream 32 byte pertama) | terbuka |
| 2 | Distinguisher XUE-AE2 **6 ronde** | terbuka |
| 3 | Distinguisher XUE-AE2 **8 ronde** | terbuka |
| 4 | Pemulihan kunci XUE-AE2 untuk berapa pun ronde >= 4, lebih murah dari 2^128 | terbuka |
| 5 | Apa pun yang lebih baik dari serangan generik terhadap 24 ronde penuh | terbuka |
| bonus | Properti struktural XUE-P (zero-sum, multicollision, subruang invarian) untuk r ronde yang tidak dimiliki permutasi acak | terbuka |

Catatan untuk tingkat bonus: XUE-P tanpa kunci bisa dibalik siapa pun (ada `PermuteInv`), jadi distinguisher pasangan
beda biasa terhadap permutasi penuh itu sepele. Yang dicari adalah properti yang tetap aneh walaupun pembalikan
diperhitungkan.

## Rekor saat ini (serangan kami sendiri)

| metode | ronde tertembus | data | detail |
|---|---|---|---|
| Kubus nonce (kubus 2^20, 8 kunci) | 4 | 2^23 keystream | `xueueanalyze noncecube` |
| Neural distinguisher MLP, beda 1 bit | 3 (~79%) | 1 juta pasangan | `RESULTS.txt` upgrade 9 |
| Neural distinguisher + kupas difusi lane ronde terakhir | 4 (58,6%, z = 108) | 2 juta pasangan | `RESULTS.txt` upgrade 10 |
| Bias bit klasik + kupas difusi | 4 (18 bit, maks z = 60) | 400 ribu pasangan | `tools/diff_bitstats.py` |
| Differential-linear menyeluruh + kupas (semua beda 1 bit, topeng 1 dan 2 bit) | 4 (semua 128 beda) | 2^13 pasangan per beda | `xueueanalyze dlscan`, upgrade 12 |
| Semua metode di atas | **5: tidak terbedakan** | sampai 1,3 x 10^8 pasangan | `RESULTS.txt` upgrade 10 dan 12 |

Jadi tingkat 1 berarti mengalahkan semua serangan kami satu ronde lebih jauh.

## Cara memulai

```bash
git clone https://github.com/Xyra77/Xueue.git && cd Xueue
# data latih: pasangan keystream XUE-AE2 5 ronde, label 1 = nonce berbeda 1 bit (bit ke-0), label 0 = nonce acak
go run ./cmd/xueueanalyze -target ae2inv -r 5 -diff 0 -samples 1000000 -seed 1 -o latih.bin neuralgen
go run ./cmd/xueueanalyze -target ae2inv -r 5 -diff 0 -samples 400000 -seed 2 -o uji.bin neuralgen
python3 tools/neural_distinguisher.py --train latih.bin --test uji.bin --bits 768
```

Target `ae2` memberi keystream mentah, `ae2inv` memberi keystream yang difusi lane ronde terakhirnya sudah dikupas
(tanpa kunci), `perm` memberi keluaran XUE-P. `-diff` dan `-diff2` memilih bit beda pada nonce. Referensi Python di
`tools/xueue_ref.py` menerima parameter `rounds` untuk semua fungsi, dan spesifikasinya lengkap di
[`SPEC.md`](SPEC.md).

## Kriteria

Distinguisher dianggap berhasil bila, pada data uji baru yang kami bangkitkan dengan benih yang tidak Anda ketahui,
akurasinya berbeda dari 50% dengan z > 5 (sekitar p < 3 x 10^-7), memakai paling banyak 2^30 keystream. Sertakan kode
atau langkah yang cukup untuk kami ulangi. Untuk pemulihan kunci, sertakan kunci yang ditemukan dari keystream yang kami
berikan, plus perkiraan kompleksitasnya.

## Mengirim hasil

Buka issue atau pull request (hasil kriptanalisis bukan rahasia). Bila temuan Anda bisa membahayakan pengguna
sungguhan, ikuti [`SECURITY.md`](SECURITY.md). Semua hasil yang terverifikasi, termasuk yang mematahkan Xueue, dicatat di
`RESULTS.txt`, `REVIEW.md`, dan tabel di atas dengan nama Anda. Tidak ada hadiah uang; proyek ini tanpa dana.

Bila XUE-P terbukti lemah, data di format XUE3 tetap aman: keamanannya bersandar pada AES-256-GCM, HKDF-SHA-512,
Argon2id, dan ML-KEM-768, dengan XUE-AE2 hanya sebagai lapisan tambahan.
