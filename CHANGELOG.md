# Changelog

All notable changes to esp-manager-server are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [semantic versioning](https://semver.org/): until 1.0.0, a new minor version may change settings or behaviour, and the notes say how to upgrade.

## [Unreleased]

## [0.5.1] - 2026-12-16

A fix on the product page and internal restructuring from an architecture review. The database schema (version 6) and the settings don't change, so 0.5.0 and 0.5.1 can replace each other.

### Fixed

- A product's *Settings* tab offered *Use the group's Public Key instead* whenever the product was in a group, also when the group had no Public Key; it now offers *Remove the Public Key* then (#21).

### Changed

- `add-product` refuses a name in use with a clear message, instead of the database's error, and creating a product in a group from the admin interface is one change with one audit entry (`create-product` naming the group), no longer followed by a `set-group` entry (#25).
- Internal: the rules for Public Keys live in one place, which the admin pages and the commands share (#21).
- Internal: product and group API keys are one module; creating and revoking a key and its audit entry are one transaction, and a database failure while creating a key is answered as a server error instead of a refused form (#22).
- Internal: publishing a release is its own package, `internal/publish`, which the upload API and the admin upload form share, with tests of its own (#23).
- Internal: the image files are one package, `internal/images`, which owns their layout, their lock, reading them with the size check, and the sweep; backups use its names (#24).
- Internal: every change in the store checks its input and writes its audit entry in the same transaction; refusals are `BadInput` (400) or `Refused` (409), and the admin pages turn them into answers in one place (#25).
- Internal: what a channel serves and what an install page offers are read in one place, `store/served.go`, by devices, the admin pages, publishing and *Make current* (#26).

## [0.5.0] - 2026-12-16

Public Keys and API keys for a whole group of products. The database moves to schema version 6 at start-up, so take a `backup` before upgrading; 0.4.x refuses it afterwards. Settings don't change, and existing products keep their own Public Keys and API keys.

### Added

- A group can hold a Public Key for its products (#17). A product's own Public Key is now optional: its uploads are checked against its own key, else its group's, and a product with neither refuses uploads (`409 no-public-key`). Set a group's key under *Edit group* on the product list or with `set-group-key <group> <public-key.pem>`; `add-product` takes the key as optional. The product's *Settings* tab shows the key in effect and where it comes from. A product that uses its group's key keeps that key as its own when it leaves the group, so its devices still accept its releases.
- Public Keys can be changed and removed (#18), a group's and a product's own, on the product list and the product's *Settings* tab or with `set-group-key <group> <public-key.pem|none>` and the new `set-public-key <product> <public-key.pem|none>`. When the change replaces or removes a key in use, the admin interface first shows which products it applies to and warns that devices only accept releases signed for the key they were built with. Releases already published stay. A product with its own key can go back to its group's.
- API keys for a whole group (#19): created and revoked under *Edit group* on the product list, or with `add-group-key <group> <name> [channel,…]` (and `revoke-key` as before). A group key uploads to every product in the group at the time of the upload, those added later included, on its channels; a product that leaves the group is no longer covered. A product's *Access* tab lists the group keys that upload to it. Database schema version 6.

### Changed

- The README describes group Public Keys and group API keys, and the CI examples (`examples/gitlab-ci.yml`, `examples/github-workflow.yml`) publish two hardware revisions of one device with one group key (#20).

## [0.4.1] - 2026-12-15

### Fixed

- The admin form accepted a device token with spaces, which the `set-device-token` command refused (#15). Both now use one rule, checked by the store: 16 to 256 printable ASCII characters without spaces, since devices send the token in an HTTP header. Existing tokens keep working. The `set-device-token` audit entry is written in the same transaction as the change.
- A factory image whose file on disk doesn't have its recorded size is no longer sent to the install pages (#16): the server answers 500 and logs it, as it already did for device images, instead of the page finding out after erasing the board.

## [0.4.0] - 2026-12-14

A public install page per product. The database moves to schema version 4 at start-up, so take a `backup` before upgrading; 0.3.x refuses it afterwards. Settings don't change.

### Added

- A public install page per product (#14, US19.11.5 and US19.11.6). *Switch on* on the *Access* tab gives the product a secret link, `/install/<slug>` (128 random bits), where anyone can install it on a board over USB from Chrome or Edge without logging in, with the same checks as the admin's install page. It offers one release: the current release of a channel (`stable` by default, following it) or one pinned release; visitors can't choose. *New link* replaces the link and *Switch off* stops the page; each change is audited (`public-install-on`, `-off`, `-new-link`, `-offer`). The *Access* tab warns when the product requires a device token, since anyone with the link can download the offered release's firmware. Successful installs are counted per day and release (count kind `install`, shown on the *Access* tab); nothing about the visitor or the board is stored. A pinned release can't be deleted while the page offers it.

### Changed

- `install` can't be a product name any more: it's the public install page's path. A product already called `install` stops being reachable; rename it by creating a new product.

## [0.3.1] - 2026-12-11

### Changed

- A product's page has tabs: *Channels* (each channel's current release, its checks and *Install on a device*, with the history folded away), *Upload*, *Access* (device token and API keys) and *Settings* (group, audit log). Its header shows the channel count, whether a device token is required and the number of API keys, and each form comes back to its own tab.
- The GitLab and GitHub CI examples send `firmware.factory.bin` with each release, so it can be installed on new devices from the admin interface.

### Fixed

- The GitLab CI example's upload command was read by YAML as a key (`Authorization: Bearer …`), so GitLab refused the job; it's a folded string now.

## [0.3.0] - 2026-12-11

Installing a release on an empty device from the browser. The database moves to schema version 3 at start-up and 0.2.x refuses it afterwards, so take a `backup` before upgrading; settings don't change. A reverse proxy must allow uploads of twice `MAX_IMAGE_SIZE` plus 1 MiB.

### Added

- Installing on an empty device from the browser (#12). A release can carry a factory image, the whole flash with the bootloader, partition table and the release's image (`firmware.factory.bin` from pioarduino), uploaded with it in the `factory` field of the upload API or the admin form, or later with the same Manifest. The server checks its layout and that its app is exactly the release's image (new codes `factory-invalid` and `factory-mismatch`), and keeps it with the image; devices are never sent it. A channel whose current release has one gets *Install on a device* on the product's page: in Chrome or Edge, it connects to a board over USB with esptool-js 0.7.1 (served by the server, the only admin page with scripts), checks the chip and flash size, erases and writes the flash, has the board verify it and resets it. Every attempt goes into the audit log as `flash-device`, with the chip and MAC address. Backups include factory images. The database moves to schema version 3 at start-up, so take a `backup` before upgrading; a 0.2.x server refuses it afterwards.

## [0.2.0] - 2026-12-08

Product groups to keep the product list organised. The database moves to schema version 2 at start-up and 0.1.x refuses it afterwards, so take a `backup` before upgrading; settings don't change.

### Added

- Product groups (#11): each product is in one group or none, and the product list shows the groups as sections with their products, Manifest fetches over 30 days per product and a total per group. Groups are created, renamed and deleted (only when empty) on the product list, a product's group is picked on its page or when creating it, and the commands `add-group <name> [description]` and `set-group <product> <group|->` do the same from the command line. Every change is in the audit log. Groups only organise the list; device addresses, tokens, API keys and access don't change. The database moves to schema version 2 when the server starts; a 0.1.x server refuses that database afterwards, so take a `backup` before upgrading.

## [0.1.1] - 2026-12-07

Fixes from a review of 0.1.0, and admin forms that browsers couldn't submit. No settings change and the database is the same, so upgrading is replacing the image.

### Changed

- A downgrade is refused with 409 `downgrade-not-from-current` when its `downgradeFrom` doesn't name the version the channel serves: devices running that version would ignore it, so the upload looked published but changed nothing (#10).

### Fixed

- Every form in the admin interface was refused in a real browser ("The form was refused: it didn't come from this site's own page"), including creating a product and the break-glass login: pages were sent with `Referrer-Policy: no-referrer`, which makes browsers send `Origin: null` with a form. Pages now say `same-origin`, and `Origin: null` is accepted when the browser's `Sec-Fetch-Site` says the form is the site's own.
- An admin session ends 24 hours after the login even while it's being used, so someone removed from `OIDC_ADMIN_GROUP` loses access within a day; before, a session used at least every 12 hours never ended (#6).
- At most 2 break-glass password checks run at once, over all addresses; each takes 64 MiB, so many attempts at the same moment could run the container out of memory. An attempt that finds no free check within 5 seconds gets 429 (#7).
- Deleting a release whose image an upload was reusing at that moment could remove the image after the upload had published it, so devices got 500 for it. Publishing and deleting now wait for each other (#8).
- Images of a product that requires a device token are sent with `Cache-Control: private`, so a CDN or caching proxy can't hand them to clients without the token; other images stay `public` (#9).
- The admin upload form's CSRF token is checked as soon as it arrives, and must come before the files, so a forged form's image is never written to disk (#10).
- Files nothing refers to are removed at start-up and once a day when they're over an hour old: unfinished uploads in `images/.incoming/` and images the database doesn't know because a publish failed after placing them (#10).
- An upload's body must arrive within 10 minutes of its sender being known (API key or login); before, a sender could hold a connection open indefinitely (#10).

## [0.1.0] - 2026-11-30

The first release: an Update Server for EspManager 0.7.0 and later.

### Added

- Devices: `/<product>/<channel>.json` serves the channel's current Manifest with `url` naming `images/<sha256>.bin`, and the image route serves it with `ETag` and a cache lifetime of a year. Neither redirects or sets cookies. An optional device token per product (`Authorization: Bearer`).
- HTTPS with a Let's Encrypt certificate (`TLS_MODE=acme`, port 80 for its checks and redirects), or plain HTTP behind a reverse proxy (`TLS_MODE=proxy`, `TRUSTED_PROXIES`).
- Uploads through the admin interface and `POST /api/v1/products/<product>/releases` with API keys, each for one product and optionally some channels. Before anything is published, the Manifest must read as a device reads it, its `manifestSignature` must verify for the channel with the product's Public Key, the image must match it and fit `MAX_IMAGE_SIZE`, and the version must be new and newer than the channel's current one, unless it's a signed downgrade. Promoting an image to another channel needs only its Manifest.
- The admin interface under `/admin/`: products and their Public Keys; each channel's history; *Make current* and deleting releases; device tokens; API keys. Server-rendered pages without scripts, under a strict Content-Security-Policy.
- Logging in through OpenID Connect with PKCE, for members of `OIDC_ADMIN_GROUP` (from the ID token or userinfo), and a local break-glass account (`ADMIN_USER` with `ADMIN_PASSWORD_FILE` or `ADMIN_PASSWORD_HASH`), limited to 5 attempts a minute per address. Sessions last 12 hours without a request.
- Daily counts of Manifest fetches per channel and whole image downloads, shown on the product page, with no addresses kept; an audit log of logins and changes, with a page to read it. Both are kept for 400 days.
- `backup` writes the database and images to one `.tar.gz` while the server runs; `restore` unpacks one into an empty volume, checking every image.
- Commands to manage products and keys from a shell: `add-product`, `set-device-token`, `add-key`, `revoke-key`; and `hash-password`, `healthcheck`, `version`.
- `SQLITE_JOURNAL_MODE=delete` for volumes on NFS.
- A Docker image, `ghcr.io/richarddeweerd/esp-manager-server`, for linux/amd64, running as a non-root user with its data in `/data`.

[Unreleased]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/richarddeweerd/esp-manager-server/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/richarddeweerd/esp-manager-server/releases/tag/v0.1.0
