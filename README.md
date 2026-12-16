# esp-manager-server

A ready-made **Update Server** for [EspManager](https://github.com/richarddeweerd/esp-manager), the Arduino library for ESP32 that handles Wi-Fi provisioning, device settings and firmware updates.

EspManager devices check an Update Server for a signed Manifest (`<server><channel>.json`) and download the firmware image it names. esp-manager-server serves exactly that, and adds what a folder of files doesn't have:

- **A Docker image**, `ghcr.io/richarddeweerd/esp-manager-server`, with one volume for all its data.
- **HTTPS** with a Let's Encrypt certificate it gets and renews itself, or plain HTTP behind a reverse proxy that does TLS.
- **Several products and channels** on one server, such as `thermostat/stable` and `thermostat/beta`.
- **An admin interface** to upload firmware, see each channel's history, make an earlier release current again and delete old ones. Log in through OpenID Connect (Authelia, Keycloak, …), with a local account for when that's down.
- **Groups of products**, such as the hardware revisions of one device, which can share a Public Key and API keys.
- **Uploads from CI** with API keys, each limited to one product or one group, and optionally some channels.
- **Checks before publishing**: an upload is refused unless its image matches the Manifest and the Manifest's signature verifies with the product's Public Key for the channel it goes on. A Manifest signed for another channel, with another key, or for another image never reaches a device.
- **Counts** of Manifest fetches per channel and downloads per image, per day, without storing anything about devices, and an **audit log** of who changed what.

The server never holds your Signing Key. You sign each release where you build it, with EspManager's `scripts/sign-firmware.py`, and upload the image and its signed Manifest. Someone who takes over the server can hold back updates, but can't make your devices install anything you didn't sign.

Contents: [Quick start](#quick-start) · [Running it](#running-it) · [Settings](#settings) · [Logging in](#logging-in) · [Publishing firmware](#publishing-firmware) · [Uploads from CI](#uploads-from-ci) · [Devices](#devices) · [Backup and restore](#backup-and-restore) · [Upgrading](#upgrading)

## Quick start

You need a host name that points at a machine with Docker, reachable from the internet on ports 80 and 443 (Let's Encrypt checks it there), and Python 3 with `openssl` where you build firmware.

1. Start the server, with an admin password of at least 12 characters in a file:

   ```bash
   mkdir esp-manager-server && cd esp-manager-server
   printf '%s\n' 'a long admin password' > admin-password && chmod 644 admin-password
   docker run -d --name esp-manager-server --restart unless-stopped \
     -p 80:80 -p 443:443 -v esp-manager-data:/data \
     -v "$PWD/admin-password:/run/secrets/admin-password:ro" \
     -e PUBLIC_URL=https://updates.example.com -e TLS_MODE=acme \
     -e ADMIN_USER=admin -e ADMIN_PASSWORD_FILE=/run/secrets/admin-password \
     ghcr.io/richarddeweerd/esp-manager-server:0.5
   ```

   The first HTTPS request gets the certificate, which takes a few seconds.

2. Make a Signing Key where you build firmware. Keep it secret and out of your repository:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/richarddeweerd/esp-manager/v0.7.0/scripts/sign-firmware.py
   python3 sign-firmware.py new-key signing-key.pem > public-key.pem
   ```

3. Open `https://updates.example.com/admin/`, log in as `admin`, and create a product, say `thermostat`, with the contents of `public-key.pem`.

4. Point the sketch at it, and build version 1.0.0:

   ```cpp
   esp.setFirmwareVersion("1.0.0");
   esp.updates().setServer("https://updates.example.com/thermostat/");
   esp.updates().setPublicKey(PUBLIC_KEY_PEM);  // the contents of public-key.pem
   esp.updates().setAutoCheck(true);
   ```

5. Build 1.1.0, sign it for the `stable` channel, and upload `stable.json` and the image on the product's page:

   ```bash
   python3 sign-firmware.py sign --key signing-key.pem --version 1.1.0 --channel stable \
     --notes "First update" .pio/build/esp32dev/firmware.bin   # writes stable.json next to it
   ```

Devices on 1.0.0 find 1.1.0 at their next check.

## Running it

The image runs the server as user 65532, with all its data in `/data`: a SQLite database, the images, and in `acme` mode the certificate. Give `/data` a volume. A Docker named volume works as is; a folder from the host must belong to 65532 (`chown 65532:65532`).

There are two ways to serve HTTPS, set by `TLS_MODE`:

- **`acme`**: the server answers HTTPS on 443 itself, with a Let's Encrypt certificate for the host in `PUBLIC_URL`, and uses port 80 for Let's Encrypt's checks and to send browsers to HTTPS. Ports 80 and 443 must reach it from the internet. [`examples/compose.acme.yaml`](examples/compose.acme.yaml) runs it with Docker Compose.
- **`proxy`**: the server answers plain HTTP on 8080 (`HTTP_ADDR`), and your reverse proxy does HTTPS for `PUBLIC_URL` and sends everything on. Set `TRUSTED_PROXIES` to the proxy's address, so the log and the login rate limit see the real client. [`examples/compose.proxy.yaml`](examples/compose.proxy.yaml) has Caddy in front of it. The proxy must allow uploads of twice `MAX_IMAGE_SIZE` plus 1 MiB (an image with its factory image), and must not cache `*.json` (the server says `no-cache`).

`PUBLIC_URL` is what devices and browsers use, so it's always `https://`, in both modes. Absolute links and the OpenID Connect redirect are built from it, and forms from any other origin are refused, so the admin interface only works when reached through that address.

Kubernetes works the same way as `proxy` with an Ingress or Gateway in front. Use one replica with a `Recreate` strategy, since the database is a file on the volume. On NFS, set `SQLITE_JOURNAL_MODE=delete`.

The server logs JSON lines to standard output: one per request (without query strings), plus logins, changes and problems. `esp-manager-server healthcheck` exits 0 when `/healthz` answers; the compose files use it.

## Settings

All settings are environment variables. Each secret can instead be given as `<NAME>_FILE`, the path of a file that holds it, which suits Docker and Kubernetes secrets. At start-up the server checks them all and lists every problem at once (exit code 3).

| Variable | Default | |
|---|---|---|
| `PUBLIC_URL` | required | The server's address for devices and browsers, `https://` plus host, and a port only in `proxy` mode. |
| `TLS_MODE` | `acme` | `acme` or `proxy`, see [Running it](#running-it). |
| `HTTP_ADDR` | `:8080` | Where `proxy` mode listens. |
| `TRUSTED_PROXIES` | none | Addresses or CIDR ranges, comma-separated, whose `X-Forwarded-For` is believed. |
| `ACME_EMAIL` | none | Given to Let's Encrypt for expiry warnings. |
| `ACME_CA` | Let's Encrypt | The ACME directory URL of another certificate authority. |
| `DATA_DIR` | `/data` | Where the database and images are kept. |
| `SQLITE_JOURNAL_MODE` | `wal` | `delete` for volumes on NFS or other network file systems, where `wal` isn't safe. |
| `MAX_IMAGE_SIZE` | `4MiB` | The largest image an upload may have, from `64KiB` to `32MiB`. |
| `ADMIN_USER` | none | The name of the local account. |
| `ADMIN_PASSWORD_FILE` | none | A file holding its password, at least 12 characters, hashed at start-up. |
| `ADMIN_PASSWORD_HASH` | none | Or its argon2id hash, from `esp-manager-server hash-password`. A plain `ADMIN_PASSWORD` is refused. |
| `OIDC_ISSUER` | none | The OpenID Connect provider's issuer URL. |
| `OIDC_CLIENT_ID` | none | The client registered there. |
| `OIDC_CLIENT_SECRET` | none | Its secret (a secret: `_FILE` works). |
| `OIDC_ADMIN_GROUP` | none | Only members of this group get in. Required with OpenID Connect. |
| `OIDC_GROUPS_CLAIM` | `groups` | The claim that lists a user's groups. |

At least one way to log in is required: the local account, OpenID Connect, or both.

## Logging in

**OpenID Connect** is the everyday way in. Register a confidential client with the provider:

- redirect URI `<PUBLIC_URL>/oidc/callback`
- scopes `openid profile email groups`
- the authorization code flow, with PKCE (S256)
- `client_secret_basic` or `client_secret_post`

and give the server its ID, secret and the group whose members may log in. With [Authelia](https://www.authelia.com/), the client looks like this (generate the secret and its digest with `authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72 --random.charset rfc3986`):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: esp-manager-server
        client_name: EspManager Update Server
        client_secret: '$pbkdf2-sha512$...'   # the digest; the server gets the plain secret
        public: false
        authorization_policy: two_factor
        consent_mode: implicit
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris:
          - https://updates.example.com/oidc/callback
        scopes: [openid, profile, email, groups]
        response_types: [code]
        grant_types: [authorization_code]
        token_endpoint_auth_method: client_secret_basic
```

Authelia leaves the groups out of the ID token by default; the server then reads them from the userinfo endpoint, so no claims policy is needed. The provider is looked up at the first login, so the server starts while it's down.

**The local account** (`ADMIN_USER`) is for when the provider is down, or for a server without one. It has its own form on the login page, and allows 5 attempts a minute per address. Each check takes 64 MiB, so at most 2 run at once; further attempts wait up to 5 seconds and are then turned away.

A session lasts 12 hours without a request, and 24 hours at most: group membership is checked at each login, so someone taken out of `OIDC_ADMIN_GROUP` loses access within a day. Every page is sent with a strict Content-Security-Policy and no scripts, and every form must come from the server's own page.

## Publishing firmware

Each **product** has its devices' address (`<PUBLIC_URL>/<product>/`), its channels, a Public Key (its own or its group's), an optional device token and its API keys. A product's name is 1–32 lower-case letters, digits and hyphens, other than the server's own paths (`admin`, `api` and the like).

**Groups** keep the product list readable: each product is in one group or none, and the list shows each group with its products, their Manifest fetches over 30 days, and a total. A common layout is a group per device family with a product per hardware revision (`thermostat-r1`, `thermostat-r2`), since each revision is built separately. Create, rename and delete groups on the product list (only an empty group can be deleted), and pick a product's group on its page, or with `add-group` and `set-group` on the command line. A group can also hold a Public Key and API keys for its products, below. Groups don't change device addresses or device tokens, and every admin may manage every group.

**Public Keys**: uploads to a product are checked against its own Public Key, or, when it has none, its group's. Give a group a key under *Edit group* on the product list (or `set-group-key <group> <public-key.pem>`), and its products without their own use it, those added later too; a product may still have its own (`set-public-key <product> <public-key.pem>`), which wins. A product with neither refuses uploads. Its *Settings* tab shows the key in effect, its fingerprint, and where it comes from.

Devices accept only releases signed with the Signing Key that belongs to the Public Key their firmware was built with, so changing a key in use is rarely what you want: devices already out there refuse releases signed with the new key until they run firmware built with it. The admin interface therefore asks first, listing the products a change applies to; releases already published stay. `none` instead of a file removes a key on the command line. A product that uses its group's key keeps it as its own when it leaves the group or moves to another one, so its devices keep accepting its releases.

A **release** is an image and its Manifest on one channel. Upload them on the product's page or [from CI](#uploads-from-ci). The server checks, before anything is published:

- the Manifest reads the way an EspManager device reads it, and its `manifestSignature` verifies with the product's Public Key (its own or its group's) **for the channel it's uploaded to**;
- the image's size and SHA-256 are those in the Manifest, and it's no larger than `MAX_IMAGE_SIZE`;
- the version is new on that channel and newer than the channel's current release, unless the Manifest is a signed downgrade (`sign-firmware.py sign --downgrade-from`).

A release passes all of them or nothing changes. The server rewrites only the Manifest's `url`, which isn't signed, to `images/<sha256>.bin`, and never signs anything itself.

**Promoting** a release from `beta` to `stable` is another upload: sign the same image for `stable` and upload only the Manifest. The server already has the image.

**Factory images**: a release can also carry the whole flash for an empty device, the bootloader, the partition table and the image, as pioarduino writes it to `.pio/build/<env>/firmware.factory.bin` (or `esptool merge-bin` from the same build). Upload it with the release, or later with the same Manifest file. The server checks that it starts with a bootloader where the chip loads it, has its partition table at 0x8000, holds exactly the release's image at the start of its `factory` or `ota_0` partition, and fits the flash its bootloader is built for. It may be up to 1 MiB larger than `MAX_IMAGE_SIZE`. Devices are never sent it; promoting the image keeps it, and it goes with the image.

**Installing on a device**: a channel whose current release has a factory image gets *Install on a device* on the product's page. Connect an empty board (or one to start over) over USB, open the page in Chrome or Edge on a computer (they have Web Serial; Safari, Firefox and phones don't), and choose its serial port. The page checks that the board's chip and flash size match the factory image, erases the flash unless you untick it, writes the image, has the board check what was written, and resets it, so it starts as a new device with its Provisioning Portal open. Each attempt, with the board's chip and MAC address, goes into the audit log. The page uses [esptool-js](https://github.com/espressif/esptool-js) by Espressif (Apache License 2.0), served by this server itself; it's the only admin page that runs scripts.

**Public install page**: on a product's *Access* tab, *Switch on* gives it a page anyone with its secret link (`/install/<32 hex digits>`) can install the product from, the same way and without logging in, for customers or colleagues. It offers one release you choose: the current release of a channel (`stable` by default), following the channel as it changes, or one release pinned by version; visitors can't pick another. When the offered release has no factory image, or the channel serves nothing, the page says nothing can be installed right now. *New link* makes the old link stop working, and *Switch off* stops the page. Anyone with the link can download the offered release's firmware, also for a product that requires a device token; the *Access* tab warns about that. Successful installs are counted per UTC day and release, and nothing about the visitor or the board is kept. A pinned release can't be deleted while the page offers it. `install` is no longer allowed as a product name.

**History**: each channel keeps every release uploaded to it. *Make current* on a release's page serves it again, for example to stop an update that turned out bad. Devices that already installed the newer version keep it, since they never install an older one unless you sign a downgrade for it; the page explains this. A release no channel serves can be deleted; its image goes once no release uses it.

The product page shows, per UTC day, how often each channel's Manifest was fetched (devices checking for updates) and how often each image was downloaded whole. No addresses or device details are kept. The **audit log** (in the menu, and per product) lists logins, uploads, *Make current*, deletes, token and key changes, group changes and devices installed from the browser, with who did them. Counts and audit entries are kept for 400 days.

## Uploads from CI

Make an API key on the product's *Access* tab. It's shown once, works only for that product, and can be limited to some channels, so a CI job can publish to `beta` while `stable` stays a decision for a person.

A **group key**, made under *Edit group* on the product list (or with `add-group-key <group> <name> [channel,…]`), works the same way for every product in the group at the time of the upload: one CI variable for all the revisions of a device, including ones added later. A product taken out of the group is no longer covered. Each product's *Access* tab lists the group keys that upload to it. `revoke-key <id>` revokes either kind.

Then:

```bash
python3 sign-firmware.py sign --key signing-key.pem --version 1.2.0 --channel beta firmware.bin
curl --fail-with-body -H "Authorization: Bearer $UPDATES_KEY" \
  -F channel=beta -F manifest=@beta.json -F image=@firmware.bin \
  https://updates.example.com/api/v1/products/thermostat/releases
```

Add `-F factory=@firmware.factory.bin` to send the factory image along.

The answer is JSON: `201` with the release, `200` with `"unchanged": true` when that exact Manifest is already current, or an error with a code and a message saying what to do:

| Code | Status | |
|---|---|---|
| `unauthorized` | 401 | No API key, or not a valid one. |
| `forbidden` | 403 | The key is for another product (or a group the product isn't in), or not for this channel. |
| `form-invalid`, `channel-invalid` | 400 | The form is missing a field, or the channel name isn't 1–32 of `A-Z a-z 0-9 _ -`. |
| `manifest-invalid` | 400 | The Manifest isn't one a device would read. |
| `unsigned`, `signature-invalid` | 400 | No `manifestSignature`, or it doesn't verify for this channel with the product's key. |
| `image-missing`, `image-mismatch` | 400 | No image, and the server doesn't have one with that SHA-256; or the image isn't the Manifest's. |
| `factory-invalid`, `factory-mismatch` | 400 | The factory image isn't laid out for an empty device; or its app isn't the Manifest's image. |
| `too-large` | 413 | The image is larger than `MAX_IMAGE_SIZE`, or the factory image more than 1 MiB larger than that. |
| `no-public-key` | 409 | The product has no Public Key of its own and its group has none either. |
| `version-exists`, `older-than-current` | 409 | The channel has this version, or a newer one current. |
| `downgrade-not-from-current` | 409 | A downgrade whose `downgradeFrom` doesn't name the channel's current version: devices running it would ignore it. |

[`examples/gitlab-ci.yml`](examples/gitlab-ci.yml) and [`examples/github-workflow.yml`](examples/github-workflow.yml) sign and upload every tagged build to `beta`, with its factory image, for two hardware revisions of one device, with one group key and the Signing Key that belongs to the group's Public Key.

## Devices

A device needs only the product's address and the Public Key:

```cpp
esp.updates().setServer("https://updates.example.com/thermostat/");
esp.updates().setPublicKey(PUBLIC_KEY_PEM);
esp.updates().setChannel("beta");  // optional, stable by default
```

The certificate from Let's Encrypt is in the bundle Arduino-ESP32 ships, so `setRootCa()` isn't needed. Devices fetch `/<product>/<channel>.json` and `/<product>/images/<sha256>.bin`; both answer without redirects or cookies, and images are cached forever, since their name is their content.

To keep a product's firmware from anyone who finds its address, set a **device token** on its page and send it from the device:

```cpp
esp.updates().addHeader("Authorization", "Bearer " DEVICE_TOKEN);
```

Devices need EspManager 0.7.0 or later, which signs the version and channel along with the image. Devices on 0.6.0 check only the image's signature, which `sign-firmware.py` also writes unless told not to; they work as long as you keep it.

## Backup and restore

```bash
docker exec esp-manager-server esp-manager-server backup - > backup-$(date +%F).tar.gz
```

writes the database and every image and factory image it uses to one `.tar.gz`, while the server runs; with Kubernetes, `kubectl exec deploy/esp-manager-server -- esp-manager-server backup - > …`. The database in it is a consistent snapshot. The certificate isn't included: a new server gets its own. Keep the backups somewhere the server can't reach; the Signing Key is never on the server, so a backup holds nothing that can sign firmware, but it does hold the hashes of API keys, device tokens and sessions.

To restore, start from an empty volume and run `restore` before the server starts on it:

```bash
docker run --rm -i -v esp-manager-data-new:/data ghcr.io/richarddeweerd/esp-manager-server:0.5 \
  restore - < backup-2026-01-31.tar.gz
```

It refuses a volume that already has a database, takes only the database and images from the archive, checks every image against its SHA-256 and the database against the images, and on any problem removes what it wrote. Then start the server with that volume.

## Upgrading

Pull the new image and recreate the container. The server updates the database by itself at start-up; it refuses a database from a newer version, so going back to an older image needs a backup made before the upgrade. Versions follow [semantic versioning](https://semver.org/): `0.3` follows the `0.3.x` fixes, `latest` follows every release, and every change is in the [CHANGELOG](CHANGELOG.md). Take a backup before a new minor version.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing and the image.

## Licence

MIT, see [LICENSE](LICENSE).
