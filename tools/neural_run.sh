#!/bin/sh
# Ulangi serangan neural distinguisher (lihat RESULTS.txt, upgrade 9). Butuh go dan python3 + numpy.
# N=1000000 (default) seperti hasil di RESULTS.txt, sekitar 40 menit di 2 vCPU; N=200000 untuk uji cepat.
set -e
N=${N:-1000000}
T=$((N * 2 / 5))
D=${D:-$(mktemp -d)}
cd "$(dirname "$0")/.."
go build -o "$D/xa" ./cmd/xueueanalyze
run() { # target ronde bit-beda jumlah-bit
	"$D/xa" -target "$1" -r "$2" -diff "$3" -samples "$N" -seed 11 -o "$D/tr.bin" neuralgen >/dev/null
	"$D/xa" -target "$1" -r "$2" -diff "$3" -samples "$T" -seed 99 -o "$D/te.bin" neuralgen >/dev/null
	python3 tools/neural_distinguisher.py --train "$D/tr.bin" --test "$D/te.bin" --bits "$4" --hidden 512,256 \
		--epochs 6 --label "$1-r$2-bit$3" 2>/dev/null
	python3 tools/diff_bitstats.py --data "$D/te.bin" --bits "$4" --label "  silang $1 r$2"
}
echo "# kalibrasi Speck32/64 (Gohr 2019, ResNet, 10^7 sampel: 5r 0,929  6r 0,788  7r 0,616  8r 0,514)"
for r in 5 6 7 8; do run speck $r 0 96; done
echo "# XUE-AE2: nonce pilihan, keystream pertama"
for r in 3 4 5; do run ae2 $r 0 768; done
echo "# XUE-P tanpa kunci (known-key)"
for r in 3 4 5; do run perm $r 0 1024; done
rm -f "$D"/*.bin
