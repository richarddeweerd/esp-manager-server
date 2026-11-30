Signed Manifests written by EspManager's `scripts/sign-firmware.py` (library 0.7.0, commit
52e2db1) with the library's test-only signing key, `test/keys/test-signing-key.pem`, and the
Signed Statement its `statement` command prints for each. `public.pem` is that key's Public Key.

`cases.txt` lists each case and the channel it's signed for. `gen.sh` wrote them:

    ./gen.sh <esp-manager>/scripts/sign-firmware.py <esp-manager>/test/keys/test-signing-key.pem .

The images are made from a fixed seed, so only the signatures change when they're regenerated.
