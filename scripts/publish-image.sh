#!/usr/bin/env bash
# Copies a built image to its release tags.
#
#   scripts/publish-image.sh <source image> <git tag> [repository]
#
# For v1.2.3 the tags are 1.2.3, 1.2 and latest; a pre-release such as v1.3.0-rc.1 only gets
# 1.3.0-rc.1. The repository defaults to ghcr.io/richarddeweerd/esp-manager-server. Copying keeps
# the digest, so the release is exactly the image that was tested.
set -euo pipefail
cd "$(dirname "$0")/.."

[ $# -ge 2 ] && [ $# -le 3 ] || { echo "usage: $0 <source image> <git tag> [repository]" >&2; exit 2; }
source=$1 tag=$2 repo=${3:-ghcr.io/richarddeweerd/esp-manager-server}

if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "$tag isn't a release tag like v1.2.3 or v1.3.0-rc.1" >&2
    exit 2
fi
version=${tag#v}
targets=("$repo:$version")
if [ -z "${BASH_REMATCH[4]}" ]; then
    targets+=("$repo:${BASH_REMATCH[1]}.${BASH_REMATCH[2]}" "$repo:latest")
fi
go run ./tools/buildimage copy "$source" "${targets[@]}"
