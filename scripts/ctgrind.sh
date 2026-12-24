#!/usr/bin/env bash
# Sır izi (src/ctgrind.rs): gizli veriye bağlı dallanma ya da bellek adresi varsa başarısız olur.
# x86-64 Linux ve valgrind (≥ 3.20) gerekir. Kullanım: scripts/ctgrind.sh [test adı süzgeci]
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none
# LTO satır içi işlevlerin adını siler (UnknownInlinedFun) ve izin listesi eşleşmez. LTO'lu derlemeyi
# sınamak için CARGO_PROFILE_RELEASE_LTO=fat verin; çıkan satırları listeyle elle karşılaştırın.
export CARGO_PROFILE_RELEASE_LTO="${CARGO_PROFILE_RELEASE_LTO:-off}"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-16}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/ctgrind}"
BIN=$(cargo test --offline --release --lib --no-run --message-format=json |
  python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d["target"]["name"]=="kaotik": print(d["executable"])' | tail -1)
LOG=$(mktemp -d)
trap 'rm -rf "$LOG"' EXIT
python3 - scripts/ctgrind.allow >"$LOG/supp" <<'PY'
import sys
# Value1: valgrind, yazmaçtaki kaydırma MİKTARI tanımsızsa bunu yazar (vektör kaydırma; sabit
# süreli). Adresler 8 bayttır, bu yüzden Value1 hiçbir zaman bir bellek dizini değildir.
print("{\n vektor-kaydirma\n Memcheck:Value1\n obj:*\n}")
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("#") or not line.strip():
        continue
    rule = line.split(" | ")[0].strip()
    leaf = rule.startswith("=")
    frames = []
    for i, f in enumerate(rule.lstrip("=").split(" < ")):
        frames += ([] if leaf and i == 0 else ["..."]) + ["fun:*" + f + "*"]
    for kind in ("Cond", "Value8", "Value16", "Value32"):
        print("{", f" {rule}", f" Memcheck:{kind}", *(f" {f}" for f in frames), "}", sep="\n")
PY
# vex-guest-max-insns: yeni derleyicinin çok uzun kod blokları valgrind'in çeviri belleğini doldurur.
vg() { # test adı, günlük
  valgrind -q --error-exitcode=9 --track-origins="${ORIGINS:-no}" --num-callers=30 --vex-guest-max-insns=30 --read-inline-info=yes \
    --suppressions="$LOG/supp" "$BIN" --exact "ctgrind::$1" --ignored --test-threads=1 >"$2" 2>&1
}
if vg ctgrind_detects_a_leak "$LOG/self"; then echo "FAIL araç bilerek konmuş sızıntıyı görmedi"; exit 1; fi
grep -q 'ERROR SUMMARY\|uninitialised' "$LOG/self" || { cat "$LOG/self"; echo "FAIL valgrind çalışmadı"; exit 1; }
echo "OK   araç sızıntıyı yakalıyor"
fail=0
one() { if vg "$1" "$LOG/$1"; then echo "OK   $1"; else echo "FAIL $1"; sed -n "/^==/p" "$LOG/$1" | sed -n "1,${LINES_MAX:-400}p"; return 1; fi; }
pids=()
for t in $("$BIN" --list --ignored | sed -n 's/^ctgrind::\(.*\): test$/\1/p' | grep -v detects | grep -- "${1:-.}"); do
  one "$t" & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || fail=1; done
exit $fail
