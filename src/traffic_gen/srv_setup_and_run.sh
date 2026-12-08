#!/bin/bash

set -euo pipefail

cd "$(dirname "$0")"
OUT=webroot
mkdir -p "$OUT"

# plik binarny: nazwa, rozmiar w KB
# bin() { [ -f "$OUT/$1" ] || head -c "$(( $2 * 1024 ))" /dev/urandom > "$OUT/$1"; }
# plik tekstowy (base64 z losowych danych), rozmiar w przybliżeniu
txt() { [ -f "$OUT/$1" ] || head -c "$(( $2 * 1024 * 3 / 4 ))" /dev/urandom | base64 -w 76 > "$OUT/$1"; }

# kilka różnych plików do ściągania przez hosty
txt index.html 5
txt page.txt 50
txt small_10k.bin 10
txt doc_100k.pdf 100
txt img_500k.jpg 500
txt archive_2m.zip 2048
txt video_10m.mp4 10240
txt big_50m.iso 51200

# ls -lh "$OUT"

exec python3 -m http.server 80 --bind 0.0.0.0 --directory "$OUT"
