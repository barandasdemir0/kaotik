#!/usr/bin/env bash
# Java bağlamasını derler ve sınar (JDK 22+). Kütüphane: KAOTIK_LIB, yoksa target/release.
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
lib=${KAOTIK_LIB:-$root/target/release/libkaotik.so}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -Xlint:all -Werror -d "$out" src/main/java/kaotik/Kaotik.java src/test/java/kaotik/KaotikTest.java
java --enable-native-access=ALL-UNNAMED -Dkaotik.lib="$lib" -cp "$out" kaotik.KaotikTest "$root/bindings/vectors/interop.txt"
