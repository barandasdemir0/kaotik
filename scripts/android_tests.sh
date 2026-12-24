#!/usr/bin/env bash
# CI: `android` işinin derlediği test ikililerini bağlı (sanal) telefonda çalıştırır.
# $1: deponun hem bu makinedeki hem telefondaki yolu.
set -euo pipefail
repo=$1
adb shell "mkdir -p $repo/tests"
adb push "$repo/tests/fixtures" "$repo/tests/" > /dev/null
adb shell getprop ro.build.version.release
while read -r bin; do
  adb push "$bin" "$repo/t" > /dev/null
  echo "== $(basename "$bin")"
  # Android'in SELinux ilkesi kabuk kullanıcısına mkfifo'yu yasaklar: o test burada kurulamaz.
  adb shell "cd $repo && chmod 755 t && TMPDIR=$repo ./t --skip reads_fifo_fully_and_bounds_it" < /dev/null
done < "$repo/tests.txt"
