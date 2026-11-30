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

### The admin interface

`/admin/` (log in at `/login`) lists the products, and for each one its channels with their history, an upload form, *Make current* and delete on each release's page, the device token and the API keys. The pages are server-rendered from `internal/server/web/` with plain forms and no scripts, so the Content-Security-Policy allows none.

Two ways in:

- **OIDC** (Authelia or any OpenID provider): the authorisation code flow with PKCE. Register a confidential client with the redirect URI `<PUBLIC_URL>/oidc/callback`, the scopes `openid profile email groups`, and `client_secret_basic` or `client_secret_post`. Only members of `OIDC_ADMIN_GROUP` (read from the `OIDC_GROUPS_CLAIM` claim of the ID token, or of userinfo when the ID token lacks it) get in. The provider is looked up at the first login, so the server starts while it's down.
- **The break-glass account** (`ADMIN_USER` with `ADMIN_PASSWORD_HASH` or `ADMIN_PASSWORD_FILE`), on its own form, 5 attempts a minute per address.

Sessions are kept in the database for 12 hours without a request, in a `__Host-` cookie (`Secure`, `HttpOnly`, `SameSite=Lax`); every form carries the session's CSRF token, and a form another site sends is refused. Everything people do is written to the audit log.

Forms are only accepted from `PUBLIC_URL`'s origin, and the cookies are `Secure`, so to log in locally put an HTTPS proxy in front at that address, for example Caddy with its own local certificate:

```bash
export PUBLIC_URL=https://localhost:8443 TRUSTED_PROXIES=127.0.0.1
caddy reverse-proxy --from https://localhost:8443 --to 127.0.0.1:8080
```

and open `https://localhost:8443/login`. For OpenID Connect, register `https://localhost:8443/oidc/callback` as a redirect URI.

### Products, keys and uploads from the command line

Besides the admin interface, products and API keys can be made with commands that work on `DATA_DIR`, also while the server runs (`kubectl exec` or `docker exec` with the server's environment):

```bash
go run ./cmd/esp-manager-server add-product thermostat public-key.pem
go run ./cmd/esp-manager-server add-key thermostat "gitlab ci" beta,stable   # prints espms_…
echo "$DEVICE_TOKEN" | go run ./cmd/esp-manager-server set-device-token thermostat   # optional
```

A release is uploaded with the files EspManager's `sign-firmware.py` writes, signed for the channel it goes on:

```bash
sign-firmware.py sign --key signing-key.pem --version 1.4.2 --channel beta firmware.bin
curl --fail-with-body -H "Authorization: Bearer $KEY" \
    -F channel=beta -F manifest=@beta.json -F image=@firmware.bin \
    https://updates.example.com/api/v1/products/thermostat/releases
```

Promoting it to `stable` means signing the same image for `stable` and uploading just the Manifest (`-F channel=stable -F manifest=@stable.json`). A refused upload answers with a JSON `error` code (`manifest-invalid`, `unsigned`, `image-mismatch`, `image-missing`, `too-large`, `signature-invalid`, `version-exists`, `older-than-current`, …) and a `message` saying what to do.

`internal/manifest` reads Manifests exactly as an EspManager device does and builds the same Signed Statement; its `testdata/` holds releases signed by `sign-firmware.py`, with the script that made them. Regenerate them when the library's statement changes.

### The image

```bash
scripts/build-image.sh --tarball esp-manager-server.tar esp-manager-server:dev
docker load < esp-manager-server.tar
```

builds the image without a Docker daemon: `tools/buildimage` puts the static `linux/amd64` binary and an empty `/data`, owned by the user the server runs as, on top of the distroless static base image, which is pinned by digest in that tool. Give `scripts/build-image.sh` registry references instead of `--tarball` to push it; credentials come from your Docker config. The same commit built with the same Go version gives the same image, since every time stamp in it is the commit's time.

## Layout

- `cmd/esp-manager-server/`: the command: `serve`, `hash-password`, `healthcheck`, `version`, the product and key commands, `backup` and `restore`.
- `internal/config/`: the environment variables, checked all at once at start-up.
- `internal/manifest/`: Manifests and SemVer read as the device reads them, the Signed Statement, signature checks.
- `internal/password/`: argon2id hashes for the local break-glass account.
- `internal/store/`: the SQLite database and its migrations, numbered SQL files in `migrations/`. A migration that has been released is never changed; add a new one.
- `internal/server/`: the HTTP routes: devices, the upload API, the admin interface and login (pages and stylesheet in `web/`), and the counts and purge that run in the background.
- `internal/backup/`: `backup` and `restore`.
- `tools/buildimage/`: builds and copies the image.
- `examples/`: the compose files and CI examples the README refers to.
- `scripts/`: the checks, the image build and the release copy, which CI calls.

## Code

- Formatted with `gofmt`; `go vet` clean.
- Standard library first. A new dependency needs a reason: the server is security-sensitive, and every module is code that runs with access to the firmware.
- Configuration comes only from environment variables (and `<NAME>_FILE` for secrets). Absolute URLs, cookies and redirects are built from `PUBLIC_URL`, never from request headers.
- Secrets (passwords, tokens, API keys, session IDs) are never logged or shown in error messages, and are stored only as hashes.
- The server never signs anything and never holds a Signing Key.
- Pages have no scripts and nothing from other sites. A form that changes something is a POST with the CSRF token, and answers with a redirect.
- Tests go next to the code they test. A fix comes with a test that fails without it.

## Merge requests

Keep each one to one change, with tests, and describe what changes for someone running the server. Commit messages say what changed and why, in plain sentences.
