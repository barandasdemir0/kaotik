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
  check "$f kaotik v12 (etiketsiz)" $f.bin "$BIN" decrypt -i "$FX/$f.v12.kao" -o "$OUT/out" -m kaotik
  check "$f aes v8"     $f.bin "$BIN" decrypt -i "$FX/$f.v8.aes"  -o "$OUT/out" -m aes
done
check "msg kaotik v12 güçlü KDF (2 GiB)" msg.bin "$BIN" decrypt -i "$FX/msg.v12s.kao" -o "$OUT/out" -m kaotik --strong-kdf
if "$BIN" decrypt -i "$FX/msg.v12s.kao" -o "$OUT/out" -m kaotik >/dev/null 2>&1; then echo "FAIL strong file opened without --strong-kdf"; fail=1; else echo "OK   strong file needs --strong-kdf"; fi
rm -f "$OUT/out"
check "seal v1"            msg.bin "$BIN" open -i "$FX/msg.v1.kpq" -o "$OUT/out" --key "$FX/test.key"
for k in test test2; do
  check "seal v2 ($k)"     msg.bin "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --key "$FX/$k.key"
done
check "seal v2 (2/3 pay)"  msg.bin "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --share "$FX/test3.share2" --share "$FX/test3.share1"
for k in test test2; do
  check "seal v3 signed ($k)" msg.bin "$BIN" open -i "$FX/msg.v3.kpq" -o "$OUT/out" --key "$FX/$k.key" --from "$FX/test.sigpub"
done
for k in test test2; do
  check "seal v4 etiketsiz signed ($k)" msg.bin "$BIN" open -i "$FX/msg.v4.kpq" -o "$OUT/out" --key "$FX/$k.key" --from "$FX/test.sigpub"
done
check "seal v5 üç aile signed (test4)" msg.bin "$BIN" open -i "$FX/msg.v5.kpq" -o "$OUT/out" --key "$FX/test4.key" --from "$FX/test.sigpub"
if "$BIN" open -i "$FX/msg.v5.kpq" -o "$OUT/out" --key "$FX/test.key" >/dev/null 2>&1; then echo "FAIL v5: wrong key accepted"; fail=1; else echo "OK   v5: wrong key rejected"; fi
check "seal v5 üç aile, u çevrilmiş (test4)" msg.bin "$BIN" open -i "$FX/msg.v5j.kpq" -o "$OUT/out" --key "$FX/test4.key" --from "$FX/test.sigpub"
check "seal v5, güçlü KDF kilitli anahtar (KKEY 2 GiB)" msg.bin "$BIN" open -i "$FX/msg.v5.kpq" -o "$OUT/out" --key "$FX/test4.strong.key"
for k in test5 test4; do
  check "seal v7 bağlı, üç aile signed ($k)" msg.bin "$BIN" open -i "$FX/msg.v7.kpq" -o "$OUT/out" --key "$FX/$k.key" --from "$FX/test.sigpub"
done
for k in test5 test; do
  check "seal v6 bağlı signed ($k)" msg.bin "$BIN" open -i "$FX/msg.v6.kpq" -o "$OUT/out" --key "$FX/$k.key" --from "$FX/test.sigpub"
done
if "$BIN" open -i "$FX/msg.v5down.kpq" -o "$OUT/out" --key "$FX/test5.key" >/dev/null 2>&1; then echo "FAIL v3 key opened an unbound (downgraded) file"; fail=1; else echo "OK   v3 key refuses unbound (downgraded) file"; fi
check "seal v4 eşik 2/3"    msg.bin "$BIN" open -i "$FX/msg.thr.kpq" -o "$OUT/out" --key "$FX/test4.key" --also-key "$FX/test.key"
if "$BIN" open -i "$FX/msg.thr.kpq" -o "$OUT/out" --key "$FX/test.key" >/dev/null 2>&1; then echo "FAIL threshold: one key accepted"; fail=1; else echo "OK   threshold: one key rejected"; fi
check "inkâr: görünen"       empty.bin "$BIN" decrypt -i "$FX/msg.deniable.kao" -o "$OUT/out"
check "inkâr: gizli"         msg.bin env KAOTIK_PASSWORD='Hd7!qZ2#pM9vL4$xR8wT' "$BIN" decrypt -i "$FX/msg.deniable.kao" -o "$OUT/out"
check "chaff CHFF2 (eski)" msg.bin "$BIN" chaff-unpack --input "$FX/msg.chff2" --output "$OUT/out"
check "stego v2 bayt biçimi (eski, BMP)" msg.bin "$BIN" stego-extract --input "$FX/msg.stego-v2.bmp" --output "$OUT/out"
check "stego v3 resim (PNG)" msg.bin "$BIN" stego-extract --input "$FX/msg.stego.png" --output "$OUT/out"
check "kaotik v12 signed --from" msg.bin "$BIN" decrypt -i "$FX/msg.v12.kao" -o "$OUT/out" -m kaotik --from "$FX/test.sigpub"
check "kaotik v11 signed --from" msg.bin "$BIN" decrypt -i "$FX/msg.v11.kao" -o "$OUT/out" -m kaotik --from "$FX/test.sigpub"
# Parola dosyadan / süreç ikamesinden (boyut bildirmeyen kaynak); ortamla birlikte verilirse ret.
printf '%s\n' "$KAOTIK_PASSWORD" > "$OUT/pw"
check "msg v12 --password-file"  msg.bin env -u KAOTIK_PASSWORD "$BIN" decrypt -i "$FX/msg.v12.kao" -o "$OUT/out" -m kaotik --password-file "$OUT/pw"
mkfifo "$OUT/pwfifo"; (cat "$OUT/pw" > "$OUT/pwfifo" &)
check "msg v12 --password-file FIFO" msg.bin env -u KAOTIK_PASSWORD "$BIN" decrypt -i "$FX/msg.v12.kao" -o "$OUT/out" -m kaotik --password-file "$OUT/pwfifo"
if "$BIN" decrypt -i "$FX/msg.v12.kao" -o "$OUT/out" -m kaotik --password-file "$OUT/pw" >/dev/null 2>&1; then echo "FAIL file+env accepted"; fail=1; else echo "OK   file+env refused"; fi
# Negatif: tek pay yetmemeli, yanlış anahtar açmamalı.
if "$BIN" open -i "$FX/msg.v1.kpq" -o "$OUT/out" --key "$FX/test2.key" >/dev/null 2>&1; then echo "FAIL wrong key accepted"; fail=1; else echo "OK   wrong key rejected"; fi
if "$BIN" open -i "$FX/msg.v2.kpq" -o "$OUT/out" --share "$FX/test3.share1" >/dev/null 2>&1; then echo "FAIL one share accepted"; fail=1; else echo "OK   one share rejected"; fi
# Kâğıt yedek: kelimelerden aynı anahtar dosyası çıkmalı (kodlama sabit kalmalı).
if "$BIN" paper-restore -o "$OUT/p" < "$FX/test4.words" >/dev/null 2>&1 && cmp -s "$OUT/p.key" "$FX/test4.key" && cmp -s "$OUT/p.pub" "$FX/test4.v3.pub"; then echo "OK   paper restore"; else echo "FAIL paper restore"; fail=1; fi
# İptal edilmiş karta şifreleme reddedilmeli; iptalsiz v2 karta izin verilmeli.
if "$BIN" seal -i "$FX/msg.bin" -o "$OUT/r.kpq" --to "$FX/test4.pub" --revoked "$FX/test4.revoke.cert" >/dev/null 2>&1; then echo "FAIL revoked key accepted"; fail=1; else echo "OK   revoked key refused"; fi
if "$BIN" seal -i "$FX/msg.bin" -o "$OUT/r.kpq" --to "$FX/test4.pub" >/dev/null 2>&1; then echo "OK   v2 card accepted"; else echo "FAIL v2 card"; fail=1; fi
if "$BIN" seal -i "$FX/msg.bin" -o "$OUT/r5.kpq" --to "$FX/test4.v3.pub" >/dev/null 2>&1 && "$BIN" open -i "$OUT/r5.kpq" -o "$OUT/out" --key "$FX/test4.key" >/dev/null 2>&1 && cmp -s "$OUT/out" "$FX/msg.bin"; then echo "OK   v3 card → v5 roundtrip"; else echo "FAIL v3 card → v5"; fail=1; fi
rm -f "$OUT/out"
if "$BIN" decrypt -i "$FX/empty.v11.kao" -o "$OUT/out" -m kaotik --from "$FX/test.sigpub" >/dev/null 2>&1; then echo "FAIL unsigned accepted with --from"; fail=1; else echo "OK   unsigned rejected with --from"; fi
# Ana anahtar onayı: test.pub.cert (test.sigkey ile) geçerli; onaysız kart reddedilir.
if "$BIN" seal -i "$FX/msg.bin" -o "$OUT/c.kpq" --to "$FX/test.pub" --trust "$FX/test.sigpub" >/dev/null 2>&1; then echo "OK   certified card accepted"; else echo "FAIL certified card"; fail=1; fi
if "$BIN" seal -i "$FX/msg.bin" -o "$OUT/c.kpq" --to "$FX/test2.pub" --trust "$FX/test.sigpub" >/dev/null 2>&1; then echo "FAIL uncertified card accepted"; fail=1; else echo "OK   uncertified card refused"; fi
exit $fail
