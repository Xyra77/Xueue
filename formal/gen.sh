#!/bin/sh
# Merangkai model: xch1_fs.pv (kerahasiaan maju + autentikasi) dan xch1_pq.pv (penyerang kuantum memecahkan DH).
cd "$(dirname "$0")"
{ cat xch1_common.pvl; sed 's/LEAK_C([a-zA-Z0-9]*)/0/; s/LEAK_S([a-zA-Z0-9]*)/0/' xch1_procs.pvl; cat queries_fs.pvl main_fs.pvl; } > xch1_fs.pv
{ cat xch1_common.pvl; sed 's/LEAK_C(\([a-zA-Z0-9]*\))/phase 1; out(c, \1)/; s/LEAK_S(\([a-zA-Z0-9]*\))/phase 1; out(c, \1)/' xch1_procs.pvl; cat queries_pq.pvl main_pq.pvl; } > xch1_pq.pv
