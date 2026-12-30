# BridgeHop

A lightweight, cross-platform **Tor bridge reachability scanner** with a modern UI.

![BridgeHop](docs/images/bridgehop-scan.png)

BridgeHop tests whether Tor bridges are reachable from your network across **all bridge
types** — `vanilla`, `obfs4`, `webtunnel`, `snowflake`, `meek`, `conjure`, and `dnstt`. It ships
with built-in bridge lists and live sources, and you can add your own.

> **What a result means (honestly):** a TCP/TLS reachability pass proves only that the
> endpoint or front host answered from your network — it is **not** proof that the bridge
> carries Tor traffic. **Real verification** (Verify page / `bridgehop verify`) runs an
> isolated Tor through exactly one bridge: **VERIFIED** only after bootstrap to 100% *and*
> real data over a circuit (S4); **STABLE** after a later-session re-pass (S5).
> BOOTSTRAPPED is explicitly *not* verified. See `docs/VERIFICATION.md` for the stage
> model and the current evidence labels — a live-network S4 pass is still UNVERIFIED
> until recorded on a direct-egress network or the owner's phone.

Built with [Tauri](https://tauri.app) (a small Rust core + web UI) and a matching command-line
companion that shares the same engine.

## Features

- **Reachability checks for every transport**
  - Fast TCP-connect probe for direct transports (`vanilla`, `obfs4`, …).
  - Front-host TLS probe (on the line's explicit port, else `:443`) for fronted/broker
    transports (`snowflake`, `meek`, `conjure`, `dnstt`, `webtunnel`) — a completed TLS
    handshake shows the front host is reachable; a failed handshake is reported as a TLS
    failure, never as "fronted".
- **Built-in lists & live sources** — the community bridge collector (with mirror fallback),
  built-in defaults for fronted transports, and your own bridges (pasted or imported from a file).
  Fetched lists are cached and served (stale) when you're offline.
- **Real verification** (desktop/CLI/Termux) — isolated Tor per bridge with S0–S5 stage
  timeline, typed failure codes, safety caps (12 candidates, 2 concurrent, stop after
  3 VERIFIED), per-network quarantine/ranking, flight-recorder export, and
  VERIFIED-only export with test time and network label.
- **Local on-device AI (dynamic)** — learns only from your own verify history on this
  device (no cloud, no telemetry), re-orders candidates live during a run, adapts
  timeouts/concurrency within the safety caps, and explains each prediction in plain
  words in all 8 languages. Predictions order candidates; they are never a verdict.
- **Deep verify** (desktop) — optionally launch the real obfs4 client (lyrebird/obfs4proxy) to
  confirm an actual handshake; prompts you to install it if it's missing.
- **Scan history & reliability** — every eligible probe (success and failure) is recorded;
  the Library lists bridges with at least one real success and ranks them by the Wilson
  lower bound of their observed success rate, then latency. Cancelled probes never count.
- **Import / export** — plain lines, `torrc`, JSON files, and per-bridge QR codes for sharing.
- **CLI companion** — scriptable scanning and exporting that shares the app's engine and database.
- **8 languages** — English, German, French, Russian, Simplified Chinese, South Azerbaijani,
  Central Kurdish, and Persian (right-to-left supported).
- **Modern, responsive UI** — light/dark theming, live result streaming, and a mobile layout.

## Architecture

```
crates/bridgehop-core   # parsing, scanning engine, sources, storage, import/export
crates/bridgehop-cli    # command-line companion (binary: `bridgehop`)
src-tauri               # Tauri desktop shell (thin command/event layer)
ui                      # SvelteKit + Tailwind front end (static SPA)
```

All logic lives in `bridgehop-core`; the desktop app and CLI are thin shells over it.

## Building from source

Requirements: a recent stable [Rust](https://rustup.rs) toolchain and
[Node.js](https://nodejs.org) 20+. (Linux also needs the WebKitGTK dev packages — see the
release workflow for the exact list.)

```sh
# Install dependencies
npm install            # root: Tauri CLI
npm --prefix ui install

# Run the desktop app in dev mode
npm run dev

# Build the desktop app (installer/bundle)
npm run build

# Build & use the CLI
cargo build --release -p bridgehop-cli
target/release/bridgehop sources --list
target/release/bridgehop scan --source obfs4 --category tested
cargo test --workspace --exclude bridgehop-app
```

### Android

BridgeHop also builds for Android (arm64). The desktop-only pieces — native file
dialogs and deep verify, which spawns pluggable-transport clients — are compiled out;
everything else (scanning every transport, live sources, history, QR) works on mobile.

Requires the Android SDK + NDK and a JDK 17. With `ANDROID_HOME` and `NDK_HOME` set:

```sh
rustup target add aarch64-linux-android
npm run tauri -- android init
npm run tauri -- android build --apk --debug --target aarch64
# → src-tauri/gen/android/app/build/outputs/apk/.../*.apk
```

## CLI usage

```sh
bridgehop scan --file bridges.txt              # scan lines from a file
bridgehop scan --source all --category tested  # fetch from a source, then scan
cat bridges.txt | bridgehop scan               # scan from stdin
bridgehop scan --file bridges.txt --format torrc > working.torrc  # save only working bridges
bridgehop sources obfs4 --category full-archive # fetch a list
bridgehop export --source snowflake --format torrc
bridgehop history                              # recent scan runs
bridgehop history --reliability                # per-bridge uptime leaderboard
```

## Releases

The release workflow (run on a `v*` tag or manually) builds the desktop bundles for Windows,
Linux, and macOS, the CLI for each platform, and an Android arm64 APK, and uploads them all to a
draft GitHub Release with SHA256SUMS, an SBOM and provenance attestations. The Android job
**fails** without the signing secrets — a debug APK is never published — and verifies the
signer against `ANDROID_CERT_SHA256`. Note: the rewritten workflow files are currently
**owner-apply** (the agent's GitHub App has no workflows permission); see PR #1 and
`docs/TRACEABILITY.md`. APK/CI execution of the new workflows is UNVERIFIED until applied.

## License

BridgeHop is free software, licensed under the
[GNU General Public License v3.0 or later](LICENSE).
