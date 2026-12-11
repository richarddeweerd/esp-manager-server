#!/usr/bin/env bash
# Vendors esptool-js, which the admin interface's install page uses to flash a device from the
# browser, from the npm registry:
#
#   scripts/update-esptool-js.sh <version>
#
# It checks the package and the dependencies the bundle includes (pako, atob-lite) against the
# registry's integrity hashes, writes bundle.js and the licences to
# internal/server/web/static/esptool-js/, and prints the SHA-256 to put in
# internal/server/esptool.go. Read the changes between versions before updating: the page runs
# this code with the admin's session.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 1 ] || { echo "usage: $0 <version>" >&2; exit 2; }
version=$1
dest=internal/server/web/static/esptool-js
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fetch <name> <version>: downloads the package into $work/<name>, checked against its integrity.
fetch() {
    local meta url want got
    meta=$(curl -sf "https://registry.npmjs.org/$1/$2")
    url=$(python3 -c 'import sys,json;print(json.loads(sys.argv[1])["dist"]["tarball"])' "$meta")
    want=$(python3 -c 'import sys,json;print(json.loads(sys.argv[1])["dist"]["integrity"])' "$meta")
    curl -sfL -o "$work/$1.tgz" "$url"
    got="sha512-$(openssl dgst -sha512 -binary "$work/$1.tgz" | base64 | tr -d '\n')"
    [ "$got" = "$want" ] || { echo "$1 $2: the download doesn't match the registry's integrity hash" >&2; exit 1; }
    mkdir "$work/$1"
    tar -xzf "$work/$1.tgz" -C "$work/$1"
}

fetch esptool-js "$version"
pkg=$work/esptool-js/package
# The bundle doesn't say which versions of pako and atob-lite it holds, and esptool-js's lock file
# isn't published: name the range its package.json asks for, with the licence of the newest
# release in that range.
deps=$(python3 - "$pkg/package.json" <<'PY'
import json, sys, urllib.request
for name, spec in json.load(open(sys.argv[1]))["dependencies"].items():
    if not spec.startswith("^"):
        sys.exit(f"{name}: can't resolve {spec}")
    major = spec[1:].split(".")[0]
    versions = json.load(urllib.request.urlopen(f"https://registry.npmjs.org/{name}"))["versions"]
    ok = [v for v in versions if v.split(".")[0] == major and "-" not in v]
    print(name, max(ok, key=lambda v: tuple(map(int, v.split(".")))), spec)
PY
)

mkdir -p "$dest"
cp "$pkg/bundle.js" "$dest/bundle.js"
cp "$pkg/LICENSE" "$dest/LICENSE"
{
    echo "esptool-js $version (Apache License 2.0, in LICENSE) bundles these packages, under their own licences."
    while read -r name v spec; do
        fetch "$name" "$v"
        licence=$(find "$work/$name/package" -maxdepth 1 -iname 'licen[cs]e*' | head -n 1)
        printf '\n## %s %s\n\nThe licence of %s %s:\n\n' "$name" "$spec" "$name" "$v"
        cat "$licence"
    done <<<"$deps"
} >"$dest/THIRD-PARTY.md"

echo "esptool-js $version: bundle.js SHA-256 $(openssl dgst -sha256 -r "$dest/bundle.js" | cut -d' ' -f1)"
echo "Put the version and SHA-256 in internal/server/esptool.go."
