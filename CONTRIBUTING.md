# Contributing

Thanks for helping.

## Building and testing

Requires [Go](https://go.dev/dl/) 1.27 or later.

```bash
go build ./cmd/esp-manager-server
```

builds the server for your own computer, and

```bash
scripts/check.sh
```

runs what every merge request is checked with: `gofmt`, `go mod tidy`, `go vet` and the tests, with the race detector. The tests need no network and no Docker; they use temporary folders for the database.

To run the server locally, behind nothing:

```bash
export PUBLIC_URL=https://updates.example.com TLS_MODE=proxy HTTP_ADDR=127.0.0.1:8080 \
    DATA_DIR=$PWD/data ADMIN_USER=admin
export ADMIN_PASSWORD_HASH=$(go run ./cmd/esp-manager-server hash-password)
go run ./cmd/esp-manager-server
```

`hash-password` asks for a password (at least 12 characters) and prints its argon2id hash. `PUBLIC_URL` must be `https://` even then, since that's what devices use; nothing checks that the address works until the server builds links from it.

### The image

```bash
scripts/build-image.sh --tarball esp-manager-server.tar esp-manager-server:dev
docker load < esp-manager-server.tar
```

builds the image without a Docker daemon: `tools/buildimage` puts the static `linux/amd64` binary and an empty `/data`, owned by the user the server runs as, on top of the distroless static base image, which is pinned by digest in that tool. Give `scripts/build-image.sh` registry references instead of `--tarball` to push it; credentials come from your Docker config. The same commit built with the same Go version gives the same image, since every time stamp in it is the commit's time.

## Layout

- `cmd/esp-manager-server/`: the command: `serve`, `hash-password`, `healthcheck`, `version`.
- `internal/config/`: the environment variables, checked all at once at start-up.
- `internal/password/`: argon2id hashes for the local break-glass account.
- `internal/store/`: the SQLite database and its migrations, numbered SQL files in `migrations/`. A migration that has been released is never changed; add a new one.
- `internal/server/`: the HTTP routes.
- `tools/buildimage/`: builds and copies the image.
- `scripts/`: the checks, the image build and the release copy, which CI calls.

## Code

- Formatted with `gofmt`; `go vet` clean.
- Standard library first. A new dependency needs a reason: the server is security-sensitive, and every module is code that runs with access to the firmware.
- Configuration comes only from environment variables (and `<NAME>_FILE` for secrets). Absolute URLs, cookies and redirects are built from `PUBLIC_URL`, never from request headers.
- Secrets (passwords, tokens, API keys, session IDs) are never logged or shown in error messages, and are stored only as hashes.
- The server never signs anything and never holds a Signing Key.
- Tests go next to the code they test. A fix comes with a test that fails without it.

## Merge requests

Keep each one to one change, with tests, and describe what changes for someone running the server. Commit messages say what changed and why, in plain sentences.
