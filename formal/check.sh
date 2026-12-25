#!/bin/sh
# Jalankan ProVerif dan periksa: semua kueri kerahasiaan/autentikasi "is true", kueri kontrol "is false".
set -e
cd "$(dirname "$0")"
sh gen.sh
fail=0
for f in xch1_fs.pv xch1_pq.pv; do
  echo "== $f"
  out=$(proverif "$f" 2>&1) || { echo "$out" | tail -30; exit 1; }
  echo "$out" | grep '^RESULT'
  if echo "$out" | grep '^RESULT' | grep -v 'event(ClientDone)' | grep -v 'not event(ServerResumed' | grep -qv 'is true\.'; then
    echo "!! ada kueri keamanan yang tidak terbukti"; fail=1
  fi
  if ! echo "$out" | grep -q 'RESULT not event(ClientDone) is false\.'; then echo "!! kontrol ClientDone gagal (model vakum?)"; fail=1; fi
  if [ "$f" = xch1_fs.pv ] && ! echo "$out" | grep -q 'RESULT not event(ServerResumed(.*)) is false\.'; then echo "!! kontrol resume gagal"; fail=1; fi
done
exit $fail
