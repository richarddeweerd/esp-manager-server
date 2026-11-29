#!/usr/bin/env bash
# Regenerates the vectors: gen.sh <sign-firmware.py> <signing key> <out dir>
set -euo pipefail
sign=$1 key=$2 out=$3
cd "$out"
img() { python3 -I -c "import sys,random; random.seed(sys.argv[1]); sys.stdout.buffer.write(bytes(random.getrandbits(8) for _ in range(int(sys.argv[2]))))" "$1" "$2" > "$1.bin"; }
case_() { # name channel version size args...
    local name=$1 channel=$2 version=$3 size=$4; shift 4
    img "$name" "$size"
    python3 -I "$sign" sign --key "$key" --version "$version" --channel "$channel" --out "$name.json" "$@" "$name.bin" >/dev/null
    python3 -I "$sign" statement --channel "$channel" "$name.json" > "$name.statement"
    echo "$name $channel" >> cases.txt
}
rm -f cases.txt
case_ plain stable 1.2.0 700
case_ notes stable 1.1.0 900 --minimum-version 1.0.0 --notes $'Fixes the display timeout.\nAnd «more» <b>&</b> "quoted" \\ back — 😀'
case_ downgrade beta 1.0.3 600 --downgrade-from 1.1.0 --downgrade-from 1.1.1
case_ prerelease beta_2-x 2.0.0-beta.1+build.7 500 --minimum-version 1.9.0-rc.2 --url https://example.com/a.bin
case_ longnotes stable 3.0.0 400 --notes-file <(python3 -I -c "print(('é'*512)[:512], end='')") --no-legacy-signature
openssl ec -in "$key" -pubout 2>/dev/null > public.pem
