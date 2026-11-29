# esp-manager-server

A ready-made **Update Server** for [EspManager](https://github.com/richarddeweerd/esp-manager), the Arduino library for ESP32 that handles Wi-Fi provisioning, device settings and firmware updates.

> **Status: in development.** Nothing has been released yet, and the details below may still change. Until the first release, any HTTPS server that serves files can be your Update Server: see [Setting up an Update Server](https://github.com/richarddeweerd/esp-manager/blob/main/docs/update-server.md) in the EspManager repository.

## What it will do

EspManager devices check an Update Server for a signed Manifest (`<server><channel>.json`) and download the firmware image it names. esp-manager-server serves exactly that, and adds what a folder of files doesn't have:

- **A Docker image** on the GitHub Container Registry, with one volume for all its data.
- **HTTPS** with a Let's Encrypt certificate it gets and renews itself, or plain HTTP behind a reverse proxy that does TLS.
- **Several products and channels** on one server, such as `thermostat/stable` and `thermostat/beta`.
- **An admin interface** to upload new firmware, see each channel's history, make an earlier release current again and delete old ones. Login through OIDC (for example Authelia), plus one local account for emergencies, set through environment variables.
- **Uploads from CI** with API keys, each limited to one product and optionally some of its channels.
- **Checks before publishing**: an upload is refused unless its image matches the Manifest and the Manifest's signature verifies with the product's Public Key for the channel it's published on. A Manifest signed for the wrong channel, with the wrong key, or for another image never reaches a device.
- **Download counts** per release and Manifest fetches per channel, without storing anything about devices.

The server never holds your Signing Key. You sign each release where you build it, with EspManager's `scripts/sign-firmware.py`, and upload the image and its signed Manifest. Someone who takes over the server can hold back updates, but can't make your devices install anything you didn't sign.

## Requirements

Devices running EspManager 0.7.0 or later, which sign the version and channel along with the image. Devices on 0.6.0 keep working with Manifests that carry the older image signature too, which `sign-firmware.py` writes by default.

## Contributing

Issues and pull requests are welcome. The project follows the conventions of [EspManager](https://github.com/richarddeweerd/esp-manager); a `CONTRIBUTING.md` follows with the first code.

## Licence

MIT, see [LICENSE](LICENSE).
