#!/usr/bin/env bash
# scripts/setup_release.sh'yi sahte bir `gh` ile sınar: yeni anahtar, var olan anahtar (dosyadan ve
# KAOTIK_PASSWORD'dan parola), yanlış parola, eşleşmeyen anahtar, eksik gh. Yazılan sırlar CI'nin
# yaptığı gibi çözülür, imzalanır ve depodaki açık anahtarla doğrulanır.
#   scripts/setup_release_test.sh target/release/kaotik
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "setup_release_test: $*" >&2; exit 1; }

mkdir -p "$t/fake" "$t/home" "$t/repo/scripts"
cat > "$t/fake/gh" <<EOF
#!/usr/bin/env bash
case "\$1 \$2" in
  "auth status") exit 0 ;;
  "secret set") [ "\$4" = "-R" ] && [ "\$5" = "o/kaotik" ] && cat > "$t/secret_\$3" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$t/fake/gh"
cd "$t/repo"
cp -R "$root/keys" .
cp "$root/KULLANIM_KILAVUZU.md" .
cp "$root/scripts/setup_release.sh" scripts/
git init -q
git remote add origin git@github.com:o/kaotik.git
git add -A
git -c user.name=t -c user.email=t@t commit -qm init
old=$("$bin" fingerprint keys/release.sigpub | sed -n 's/^Fingerprint: *//p')

export PATH="$t/fake:$PATH" HOME="$t/home" KAOTIK_BIN="$bin"
unset KAOTIK_PASSWORD
run() { scripts/setup_release.sh "$@" > "$t/out" 2>&1; }
secrets() { ls "$t"/secret_* 2>/dev/null | wc -l | tr -d ' '; }

run && fail "argümansız çalıştı"
run --new || { cat "$t/out"; fail "--new"; }
new=$("$bin" fingerprint keys/release.sigpub | sed -n 's/^Fingerprint: *//p')
[ "$new" != "$old" ] || fail "açık anahtar değişmedi"
grep -q "$new" KULLANIM_KILAVUZU.md keys/README.md || fail "parmak izi belgelere yazılmadı"
! grep -q "$old" KULLANIM_KILAVUZU.md keys/README.md || fail "eski parmak izi kaldı"
[ "$(secrets)" = 2 ] || fail "iki sır yazılmadı"
# CI'deki adımlar: base64 çöz, imzala, depodaki açık anahtarla doğrula.
base64 -d < "$t/secret_KAOTIK_RELEASE_SIGNING_KEY" > "$t/k.sigkey"
echo sums > "$t/sums"
KAOTIK_PASSWORD=$(cat "$t/secret_KAOTIK_RELEASE_KEY_PASSWORD") "$bin" sign -i "$t/sums" --key "$t/k.sigkey" -o "$t/sums.sig" 2>/dev/null
"$bin" verify-sig -i "$t/sums" --sig "$t/sums.sig" --pub keys/release.sigpub > /dev/null 2>&1 || fail "CI imzası doğrulanmadı"
run --new && fail "yedeğin üzerine yazdı"

b=$HOME/.kaotik-release
rm -f "$t"/secret_*
run "$b/release.sigkey" "$b/release.password" && [ "$(secrets)" = 2 ] || fail "var olan anahtar (dosya)"
rm -f "$t"/secret_*
KAOTIK_PASSWORD=$(cat "$b/release.password") run "$b/release.sigkey" && [ "$(secrets)" = 2 ] || fail "var olan anahtar (ortam)"
rm -f "$t"/secret_*
echo yanlis > "$t/wrong"
run "$b/release.sigkey" "$t/wrong" && fail "yanlış parola kabul edildi"
git checkout -q -- keys
run "$b/release.sigkey" "$b/release.password" && fail "eşleşmeyen anahtar yüklendi"
[ "$(secrets)" = 0 ] || fail "başarısız denemede sır yazıldı"
# gh yok: sistem araçları, gh dışında (CI makinelerinde /usr/bin/gh kurulu gelir).
mkdir "$t/nogh"
for d in /usr/bin /bin; do
    for f in "$d"/*; do
        n=${f##*/}
        [ "$n" = gh ] || [ -e "$t/nogh/$n" ] || [ -L "$t/nogh/$n" ] || ln -s "$f" "$t/nogh/$n"
    done
done
PATH="$t/nogh" run --new && fail "gh olmadan çalıştı"
grep -q "gh (GitHub CLI)" "$t/out" || fail "gh hatası yok"
# gh var ama oturum yok.
mkdir "$t/noauth"
printf '#!/bin/sh\nexit 1\n' > "$t/noauth/gh"
chmod +x "$t/noauth/gh"
PATH="$t/noauth:$PATH" run --new && fail "gh oturumu olmadan çalıştı"
grep -q "gh oturumu yok" "$t/out" || fail "oturum hatası yok"
echo "setup_release_test OK"
