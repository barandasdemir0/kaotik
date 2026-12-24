#!/usr/bin/env bash
# Fuzz için çalışma KOPYASINDA Argon2id'yi (64 MiB, t=3 → 64 KiB, t=1) ve çözmedeki en az süreyi
# küçültür; yoksa parolalı hedefler saniyede ~10 deneme yapar. Yalnızca geçici kopyada ya da CI'de
# çağırın: üretim kaynağında bilerek hiçbir "zayıf KDF" anahtarı yoktur.
# Kullanım: fuzz/fast_kdf.sh <deponun geçici kopyası>
set -euo pipefail
cd "$1"
if [ -z "${CI:-}" ] && [ -e .git ]; then
  echo "Bu bir git deposu: önce geçici bir kopya çıkarın" >&2
  exit 1
fi
sub() { # dosya, eski, yeni: tam bir kez geçmeli
  [ "$(grep -cF -- "$2" "$1")" = 1 ] || { echo "$1: '$2' bulunamadı" >&2; exit 1; }
  python3 - "$@" <<'PY'
import sys
f, a, b = sys.argv[1:4]
s = open(f, encoding="utf-8").read()
open(f, "w", encoding="utf-8").write(s.replace(a, b))
PY
}
sub src/crypto.rs '.m_cost(65536) // 64 MiB' '.m_cost(64)'
sub src/crypto.rs '.t_cost(3)' '.t_cost(1)'
sub src/crypto.rs 'pub const STRONG_M_KIB: u32 = 2 * 1024 * 1024;' 'pub const STRONG_M_KIB: u32 = 64;'
sub src/lib.rs 'const MIN_DECRYPT_DURATION: Duration = Duration::from_millis(120);' 'const MIN_DECRYPT_DURATION: Duration = Duration::from_millis(0);'
echo "fast KDF: $1"
