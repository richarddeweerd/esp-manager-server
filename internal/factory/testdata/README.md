# Factory image test data

Cut from real pioarduino output: EspManager's `examples/Basic` (0.11.0's code), built with the pioarduino
platform 55.03.312-1 (Arduino-ESP32 3.3.12) for `esp32dev`, `esp32-s3-devkitc-1` and
`esp32-c3-devkitm-1`.

- `head-<chip>.bin` is the first 64 KiB of `firmware.factory.bin`: the bootloader (at 0x1000 on the
  ESP32, at 0 on the others), the partition table at 0x8000, and the empty space up to the first
  app partition at 0x10000.
- `app-<chip>.bin` is the first 4 KiB of that build's `firmware.bin`, the app image.

The tests put a head and an app (or a changed copy) together into a factory image, as
`firmware.factory.bin` does with the whole app.
