#!/usr/bin/env bash
# Protokol modellerini (proofs/*.pv) ProVerif ile çalıştırır; her sonuç proofs/*.expected ile aynı olmalı.
# Beklenen "false" satırlar bilinçli sınırlardır (modellerdeki açıklamalar).
set -euo pipefail
cd "$(dirname "$0")/../proofs"
PV=${PROVERIF:-proverif}
fail=0
for f in *.pv; do
  got=$("$PV" "$f" | grep '^RESULT' | sed 's/_[0-9]\+\b//g')
  if diff <(echo "$got") "${f%.pv}.expected" >/dev/null; then
    echo "OK   $f ($(echo "$got" | wc -l) sonuç)"
  else
    echo "FARK $f"; diff <(echo "$got") "${f%.pv}.expected" || true; fail=1
  fi
done
exit $fail
