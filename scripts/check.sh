#!/usr/bin/env bash
# The checks every merge request runs: formatting, go vet and the tests.
set -euo pipefail
cd "$(dirname "$0")/.."

# The module's own packages only: CI keeps the module cache in .go/ inside the checkout.
unformatted=$(gofmt -l $(go list -f '{{.Dir}}' ./...))
if [ -n "$unformatted" ]; then
    echo "not formatted with gofmt (run gofmt -w .):" >&2
    echo "$unformatted" >&2
    exit 1
fi
go mod tidy -diff
go vet ./...
go test -race -timeout 5m "$@" ./...
