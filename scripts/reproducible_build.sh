#!/usr/bin/env bash
# Tekrarlanabilir derleme: kaynak iki AYRI dizine kopyalanıp iki kez derlenir; ikililer bayt bayt
# aynı olmalıdır. Böylece herkes yayımlanan ikilinin bu kaynaktan geldiğini kendisi doğrulayabilir
# (SHA-256 karşılaştırarak). Kullanım: scripts/reproducible_build.sh [çıktı_dizini]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/target/repro}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)"
export CARGO_INCREMENTAL=0
build() { # $1 = kopya dizini
  mkdir -p "$1"
  git -C "$ROOT" ls-files -z | (cd "$ROOT" && xargs -0 cp --parents -t "$1")
  # Mutlak yollar ikiliye girmesin: kaynak ve cargo evi sabit adlara eşlenir.
  ( cd "$1" && RUSTFLAGS="--remap-path-prefix=$1=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
      cargo build --release --locked --offline --bin kaotik >/dev/null 2>&1 )
  sha256sum "$1/target/release/kaotik" | cut -d' ' -f1
}
A="$(build "$WORK/a")"
B="$(build "$WORK/b-farkli-yol")"
echo "build 1: $A"
echo "build 2: $B"
if [ "$A" != "$B" ]; then
  echo "FAIL: builds differ" >&2
  exit 1
fi
mkdir -p "$OUT"
cp "$WORK/a/target/release/kaotik" "$OUT/kaotik"
echo "OK: reproducible -> $OUT/kaotik"
