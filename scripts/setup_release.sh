#!/usr/bin/env bash
# Sürüm imzasını tek komutla kurar: GitHub'daki iki sırrı (KAOTIK_RELEASE_SIGNING_KEY,
# KAOTIK_RELEASE_KEY_PASSWORD) yazar. Kendi bilgisayarınızda, deponun kökünde çalıştırın; `gh`
# oturumu açık ve depoda yönetici yetkisi olmalı.
#
#   scripts/setup_release.sh release.sigkey parola.txt   # var olan anahtar (keys/release.sigpub'ın eşi)
#   scripts/setup_release.sh --new                       # yeni anahtar: rastgele parola, keys/ güncellenir
#
# Var olan anahtar önce keys/release.sigpub ile denenir: eşleşmeyen anahtar yüklenmez. Parola dosyası
# yerine KAOTIK_PASSWORD ortam değişkeni de olur. --new anahtarı ve parolasını KAOTIK_RELEASE_BACKUP
# dizinine (varsayılan ~/.kaotik-release, yalnızca sahibi okur) yazar; GitHub sırları geri okunamaz,
# yedek yalnızca oradadır. --new keys/release.sigpub'ı ve belgelerdeki parmak izini değiştirir: bunlar
# commit'lenip itilmeden yeni etiket imzalanamaz (CI imzayı depodaki açık anahtarla doğrular).
# Kaotik ikilisi: KAOTIK_BIN, yoksa target/release/kaotik (gerekirse derlenir).
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"

die() { echo "setup_release: $*" >&2; exit 1; }
# Kaotik'in bilgi satırları yalnızca hata olursa gösterilir.
quiet() { local out; out=$("$@" 2>&1) || { printf '%s\n' "$out" >&2; return 1; }; }
command -v gh >/dev/null || die "gh (GitHub CLI) gerekli"
gh auth status >/dev/null 2>&1 || die "gh oturumu yok: önce 'gh auth login'"
repo=$(git remote get-url origin | sed -E 's#(\.git)?/*$##; s#^.*github\.com[:/]##')
[[ $repo == */* ]] || die "origin bir GitHub deposu değil: $repo"

bin=${KAOTIK_BIN:-target/release/kaotik}
if [ ! -x "$bin" ]; then
    [ -z "${KAOTIK_BIN:-}" ] || die "KAOTIK_BIN çalıştırılamıyor: $bin"
    cargo build --release --quiet
fi

work=$(mktemp -d)
trap 'for f in "$work"/*; do [ -f "$f" ] && { shred -u "$f" 2>/dev/null || rm -f "$f"; }; done; rm -rf "$work"' EXIT

if [ "${1:-}" = "--new" ]; then
    backup=${KAOTIK_RELEASE_BACKUP:-$HOME/.kaotik-release}
    [ ! -e "$backup/release.sigkey" ] || die "$backup/release.sigkey zaten var; üzerine yazılmaz"
    mkdir -p "$backup"
    chmod 700 "$backup"
    head -c 32 /dev/urandom | base64 | tr -d '\n=' > "$backup/release.password"
    unset KAOTIK_PASSWORD
    quiet "$bin" sign-keygen -o "$backup/release" --protect --password-file "$backup/release.password"
    key=$backup/release.sigkey
    pass=$backup/release.password
    fp() { "$bin" fingerprint "$1" | sed -n 's/^Fingerprint: *//p'; }
    old=$( [ -f keys/release.sigpub ] && fp keys/release.sigpub || true)
    mkdir -p keys
    cp "$backup/release.sigpub" keys/release.sigpub
    new=$(fp keys/release.sigpub)
    [ -n "$new" ] || die "parmak izi okunamadı"
    # Belgelerdeki eski parmak izi yenisiyle değişir.
    if [ -n "$old" ]; then
        git grep -l -F "$old" -- ':!*.sigpub' | while IFS= read -r f; do
            sed -i.bak "s/$old/$new/g" "$f" && rm -f "$f.bak"
        done
    fi
elif [ $# -ge 1 ]; then
    key=$1
    [ -f "$key" ] || die "anahtar dosyası yok: $key"
    if [ $# -ge 2 ]; then
        pass=$2
        unset KAOTIK_PASSWORD
    elif [ -n "${KAOTIK_PASSWORD:-}" ]; then
        pass=$work/password
        printf '%s' "$KAOTIK_PASSWORD" > "$pass"
        unset KAOTIK_PASSWORD # kaotik ikisini birden kabul etmez
    else
        die "parola: ikinci argüman (dosya) ya da KAOTIK_PASSWORD"
    fi
else
    sed -n '2,14s/^# \{0,1\}//p' "$0" >&2
    exit 2
fi

# Anahtar depodaki açık anahtarın eşi mi: CI'nin yaptığı gibi imzala ve keys/release.sigpub ile doğrula.
head -c 64 /dev/urandom > "$work/probe"
quiet "$bin" sign -i "$work/probe" --key "$key" --password-file "$pass" -o "$work/probe.sig" \
    || die "anahtar açılamadı (parola yanlış mı?)"
quiet "$bin" verify-sig -i "$work/probe" --sig "$work/probe.sig" --pub keys/release.sigpub \
    || die "anahtar keys/release.sigpub ile eşleşmiyor; yüklenmedi"

base64 < "$key" | tr -d '\n' > "$work/key.b64"
gh secret set KAOTIK_RELEASE_SIGNING_KEY -R "$repo" < "$work/key.b64"
gh secret set KAOTIK_RELEASE_KEY_PASSWORD -R "$repo" < "$pass"
echo "Sırlar yazıldı: $repo"
"$bin" fingerprint keys/release.sigpub | sed -n '1p'
if [ "${1:-}" = "--new" ]; then
    echo "Yedek: $backup (release.sigkey, release.password)"
    echo "Değişen dosyalar:"
    git status --short
fi
