#!/usr/bin/env bash
# Builds the server for linux/amd64 and its container image, without a Docker daemon.
#
#   scripts/build-image.sh <reference>…            push the image to these references
#   scripts/build-image.sh --tarball <file> <ref>  write it to <file> for `docker load`, as <ref>
#
# VERSION sets the version the binary reports (default: git describe). SOURCE_DATE_EPOCH sets
# the time stamped on the image (default: the last commit's time), so the same commit built with
# the same Go version gives the same image. Registry credentials come from the Docker config.
set -euo pipefail
cd "$(dirname "$0")/.."

tarball=()
if [ "${1:-}" = "--tarball" ]; then
    [ $# -eq 3 ] || { echo "usage: $0 --tarball <file> <reference>" >&2; exit 2; }
    tarball=(-tarball "$2")
    shift 2
fi
[ $# -ge 1 ] || { echo "usage: $0 <reference>… | --tarball <file> <reference>" >&2; exit 2; }

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=$VERSION" -o "$out/esp-manager-server" ./cmd/esp-manager-server

tags=()
for ref in "$@"; do tags+=(-tag "$ref"); done
go run ./tools/buildimage build -version "$VERSION" "${tarball[@]}" "${tags[@]}" "$out/esp-manager-server"
