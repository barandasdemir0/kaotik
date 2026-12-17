#!/usr/bin/env bash
# Eski ve yeni biçimdeki sabit test dosyalarını verilen ikiliyle açar; birebir aynı çıktı bekler.
set -euo pipefail
BIN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
FX="$(cd "$(dirname "$0")/../tests/fixtures" && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
export KAOTIK_PASSWORD='kX9#vL2qT!m8Rz4$wP7n'
fail=0
check() { # açıklama, beklenen, komut...
  local what="$1" want="$2"; shift 2
  if "$@" >/dev/null 2>&1 && cmp -s "$OUT/out" "$FX/$want"; then echo "OK   $what"; else echo "FAIL $what"; fail=1; fi
  rm -f "$OUT/out"
}
for f in msg empty; do
  check "$f kaotik v5"  $f.bin "$BIN" decrypt -i "$FX/$f.v5.kao"  -o "$OUT/out" -m kaotik
  check "$f kaotik v10" $f.bin "$BIN" decrypt -i "$FX/$f.v10.kao" -o "$OUT/out" -m kaotik
  check "$f kaotik v11" $f.bin "$BIN" decrypt -i "$FX/$f.v11.kao" -o "$OUT/out" -m kaotik
  check "$f aes v8"     $f.bin "$BIN" decrypt -i "$FX/$f.v8.aes"  -o "$OUT/out" -m aes
done
check "seal v1"            msg.bin "$BIN" open -i "$FX/msg.v1.kpq" -o "$OUT/out" --key "$FX/test.key"
for k in test test2; do
  check "seal v2 ($k)"     msg.bin "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --key "$FX/$k.key"
done
check "seal v2 (2/3 pay)"  msg.bin "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --share "$FX/test3.share2" --share "$FX/test3.share1"
for k in test test2; do
  check "seal v3 signed ($k)" msg.bin "$BIN" open -i "$FX/msg.v3.kpq" -o "$OUT/out" --key "$FX/$k.key" --from "$FX/test.sigpub"
done
check "kaotik v11 signed --from" msg.bin "$BIN" decrypt -i "$FX/msg.v11.kao" -o "$OUT/out" -m kaotik --from "$FX/test.sigpub"
# Negatif: tek pay yetmemeli, yanlış anahtar açmamalı.
if "$BIN" open -i "$FX/msg.v1.kpq" -o "$OUT/out" --key "$FX/test2.key" >/dev/null 2>&1; then echo "FAIL wrong key accepted"; fail=1; else echo "OK   wrong key rejected"; fi
if "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --share "$FX/test3.share1" >/dev/null 2>&1; then echo "FAIL one share accepted"; fail=1; else echo "OK   one share rejected"; fi
if "$BIN" decrypt -i "$FX/empty.v11.kao" -o "$OUT/out" -m kaotik --from "$FX/test.sigpub" >/dev/null 2>&1; then echo "FAIL unsigned accepted with --from"; fail=1; else echo "OK   unsigned rejected with --from"; fi
exit $fail
