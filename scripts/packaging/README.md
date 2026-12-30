# Packaging: Tor Expert Bundle (K7/K8) — UNVERIFIED

Status: **UNVERIFIED until CI/device.** The fetch + alignment scripts
below were exercised locally on 2026-12-30 against the pinned
Android bundles (hash + ELF alignment, see Evidence), but no APK or
desktop bundle containing tor/lyrebird has been built or run on a
device yet, and the OpenPGP signature step has not yet succeeded
anywhere (key fetch was blocked in the dev environment). Do not
claim K7/K8 done until a CI release build packages these files and
the result is verified on hardware.

## Pinned bundle

- Tor Expert Bundle **16.0.4** (tor 0.4.9.18), the version already
  referenced in `docs/VERIFICATION.md` / `docs/LIVE-TESTING.md`.
- Per-target SHA-256 pins live in `fetch-tor-bundle.sh`; they were
  taken 2026-12-30 from
  `https://dist.torproject.org/torbrowser/16.0.4/sha256sums-signed-build.txt`.
- Signature: OpenPGP signature on `sha256sums-signed-build.txt`,
  Tor Browser Developers signing key, primary fingerprint
  `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` (pinned in the script;
  key fetched via WKD, fallback `hkps://keys.openpgp.org`, into an
  isolated temporary `GNUPGHOME`; the signing subkey must belong to
  that key). Verification is fail-closed; `--skip-signature` is a
  dev-only downgrade that labels the output UNVERIFIED and must
  never be used for a release build.

```sh
scripts/packaging/fetch-tor-bundle.sh android-arm64-v8a   build/tor-bundle
scripts/packaging/fetch-tor-bundle.sh android-armeabi-v7a build/tor-bundle
scripts/packaging/fetch-tor-bundle.sh linux-x86_64        build/tor-bundle
# … linux-aarch64, macos-x86_64, macos-aarch64, windows-x86_64, windows-i686
scripts/packaging/check-alignment.sh build/tor-bundle/android-arm64-v8a \
                                     build/tor-bundle/android-armeabi-v7a
```

Each fetch writes `.bridgehop-tor-bundle-provenance.txt` into the
extracted tree (bundle name, version, SHA-256, source URL, signature
status, UNVERIFIED label). Nothing downloaded is ever executed by
these scripts.

## Bundle layout (verified by listing the 16.0.4 Android tarballs)

```text
data/geoip, data/geoip6, data/torrc-defaults
docs/*.txt                      (upstream licenses — must ship)
tor/libTor.so                   (Android: PIE executable, already lib*.so-named)
tor/pluggable_transports/lyrebird
tor/pluggable_transports/conjure-client
tor/pluggable_transports/pt_config.json
tor/pluggable_transports/README.CONJURE.md
```

Desktop bundles have the same shape with platform tor/PT binary
names under `tor/` and `tor/pluggable_transports/` (not re-listed
here; the fetch script does not assume names beyond extraction).

## Android layout (K7) — target state, not yet wired

Native libraries must ship inside the APK and be executed from the
app's native library directory (read-only install location), never
from writable storage (app files/cache/downloads):

```text
lib/arm64-v8a/libTor.so            <- tor/libTor.so (android-aarch64 bundle)
lib/arm64-v8a/libLyrebird.so       <- tor/pluggable_transports/lyrebird (renamed)
lib/arm64-v8a/libConjureClient.so  <- tor/pluggable_transports/conjure-client (renamed)
lib/armeabi-v7a/libTor.so          <- tor/libTor.so (android-armv7 bundle)
lib/armeabi-v7a/libLyrebird.so     <- tor/pluggable_transports/lyrebird (renamed)
lib/armeabi-v7a/libConjureClient.so
assets/tor/geoip, geoip6, torrc-defaults, pt_config.json, docs/*.txt
```

Open wiring (coordinator/owner, needs the Tauri/Gradle Android
project, which is generated in CI — there is no `src-tauri/gen/` in
this checkout):

1. Copy/rename the files above into the Android project's
   `jniLibs/<abi>/` (or Tauri equivalent) during the release build,
   after `fetch-tor-bundle.sh` + `check-alignment.sh` pass.
2. Ensure native libs are extracted to the native library directory
   in an executable form (packaging options such as
   `extractNativeLibs` / legacy packaging interact with 16 KB zip
   alignment; the exact setting must be validated on a 16 KB-page
   device — UNVERIFIED).
3. Runtime code must resolve tor/PT paths from the native library
   directory only, refuse writable-storage executables, and keep the
   existing space-free PT path rule (T4). Today the app shell
   reports real verification as desktop-only; enabling it on Android
   is separate work.
4. Ship `docs/*.txt` license files and `data/geoip*` with the app;
   tor needs a writable DataDirectory in app-private storage (the
   binaries themselves stay read-only).

## Desktop layout (K8) — target state, not yet wired

Ship the extracted bundle tree as app resources next to the
executable (e.g. `tor/` + `tor/pluggable_transports/` + `data/` +
`docs/`), resolved relative to the install location, never from a
user-writable download directory. `verify`/`connect` already accept
explicit `--tor`/`--pt` paths and search a BridgeHop `pt/` data dir
then `PATH`; pointing them at the bundled copies by default is
coordinator wiring. macOS signing/notarization and Windows
SmartScreen treatment of the bundled binaries are UNVERIFIED.

## 16 KB alignment

`check-alignment.sh` requires every ELF `PT_LOAD` segment to have
`p_align >= 16384` and `p_vaddr ≡ p_offset (mod 16384)` (via
`readelf -lW`; absent `readelf` ⇒ UNVERIFIED, exit 3). This is the
ELF half of the gate; the APK half is `zipalign -c -P 16 -v 4` in
the release workflow, and loading on a 16 KB-page device is the
final proof (HARDWARE-PENDING).

## Updating the pin

1. Pick the new Tor Browser/Expert Bundle version from
   torproject.org; update `BUNDLE_VERSION` and **all eight**
   SHA-256 pins from that version's `sha256sums-signed-build.txt`
   in the same commit (never a partial pin update).
2. Run `fetch-tor-bundle.sh` for both Android targets **without**
   `--skip-signature`; the signature step must pass.
3. Run `check-alignment.sh` on both Android trees.
4. Record version + hashes + signature result in
   `docs/VERIFICATION.md` / `docs/SECURITY.md` and re-run the
   hermetic lab + a device check before releasing.

## Evidence (2026-12-30, local)

- `sha256sums-signed-build.txt` fetched from dist.torproject.org;
  android-aarch64 and android-armv7 16.0.4 tarballs downloaded and
  SHA-256-matched against it (and against the pins in the script).
- Both Android bundles list `tor/libTor.so` +
  `tor/pluggable_transports/{lyrebird,conjure-client}`; all six
  binaries are PIE executables (aarch64 / ARM) with every `PT_LOAD`
  `p_align = 0x4000` (16384) per `readelf -lW`.
- OpenPGP signature verification: **NOT RUN successfully** — WKD
  and keyserver key fetch were blocked in the dev environment
  (`NO_PUBKEY`); the script's signature path is UNVERIFIED until CI.
- APK/desktop packaging, native-lib extraction, on-device exec:
  **UNVERIFIED / HARDWARE-PENDING.**
