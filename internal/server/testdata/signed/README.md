A release signed by EspManager's `scripts/sign-firmware.py` (library 0.7.0, commit 52e2db1) with
the library's test-only signing key, `test/keys/test-signing-key.pem`:

    head -c 3000 /dev/urandom > firmware.bin
    sign-firmware.py sign --key test-signing-key.pem --version 1.2.0 --channel stable \
        --url firmware-1.2.0.bin --notes 'First <signed> release & more' \
        --minimum-version 1.0.0 firmware.bin
    sign-firmware.py statement --channel stable stable.json > statement.txt
    openssl ec -in test-signing-key.pem -pubout > public.pem

`statement.txt` is the Signed Statement the device checks `manifestSignature` against.
