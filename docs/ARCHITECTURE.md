# Architecture

BridgeHop is a Tor bridge reachability scanner plus (since P3) an
isolated-Tor verification engine. All logic lives in one Rust core crate;
the desktop/Android app and the CLI are thin shells over it. The UI never
computes a verdict — verdicts are computed in core from stage evidence.

Status labels follow SPEC R3: VERIFIED / SIMULATED / LIVE-NETWORK-VERIFIED /
UNVERIFIED / BLOCKED / NOT RUN / HARDWARE-PENDING. As of 2026-12-30 no
live-network S4 pass has been recorded, so nothing here is
LIVE-NETWORK-VERIFIED (see `docs/LIVE-TESTING.md`).

## Workspace layout

```
crates/bridgehop-core   engine: parse, scan, verify, sources, store, io
crates/bridgehop-cli    CLI companion (binary: bridgehop)
src-tauri               Tauri 2 shell (desktop + Android), thin command/event layer
ui                      SvelteKit + Tailwind front end (static SPA, 8 locales)
scripts/termux          Termux autopilot (bash) + hermetic test suite
docs                    SPEC, TRACEABILITY, and the deliverable docs
```

Workspace version 1.2.14, edition 2021, MSRV 1.89, GPL-3.0-or-later.
Plain `cargo build`/`test`/`clippy` target core+CLI (the default members);
the Tauri app (`bridgehop-app`) embeds `ui/build` and is built explicitly.
Release profile is smallest-binary-first (`opt-level = "z"`, LTO,
`panic = "abort"`, stripped) because binary size is a stated constraint.

## Core modules (`crates/bridgehop-core/src/`)

| Module | Responsibility |
|---|---|
| `model.rs` | `Bridge`, `Transport` (incl. preserved `Unknown`), `FrontTarget{connect_host,port,sni,http_host}`, `Reachability`, typed `Verdict`, `ScanResult` |
| `parse/` | Strict tokenised bridge-line parser: normalisation (Persian/Arabic digits, bidi/ZW/BOM, fullwidth `:`/`=`, Telegram artefacts, `meek_azure` alias), exact-token endpoint, parameter validation, `invalid_reason`, case-preserving `stable_id`; `placeholder.rs` classifies documentation/reserved ranges that are never dialed (T1 partial) |
| `scan/` | S1 reachability: `tcp.rs` staggered multi-address DNS/connect (D23) under one absolute deadline (D24); `fronted.rs` TLS probes to every front target (D5); `deep/` obfs4 PT handshake via real lyrebird/obfs4proxy (S2, desktop, `deep-verify` feature) |
| `verify/` | S0–S4 engine: `mod.rs` evidence model + typed `FailureCode`; `engine.rs` isolated tor lifecycle; `control.rs` SAFECOOKIE control client; `data.rs` S4 socks5h data stage; `ranking.rs` decay/Thompson/quarantine pure functions; `simulator.rs` censor simulator + trap suite (test-only, SIMULATED) |
| `capability.rs` | Single transport × stage registry (D25) generating `docs/TRANSPORT-SUPPORT.md` and backing CLI `capabilities` |
| `sources/` | Built-in lists, live collector fetch with mirror fallback, cache (`cache.rs`: merge-never-shrink, atomic writes, 7-day freshness TTL) |
| `store/` | SQLite persistence (bundled rusqlite): `bridge`, `scan_run`, `scan_result`; reliability computed on the fly (Wilson ranking) |
| `redact.rs` | T14 redaction of fronts/SNIs, URLs, certs, IPs, fingerprints, paths |
| `io.rs` | Import/export: plain lines, torrc, JSON, QR SVG, SlipNet URI |
| `paths.rs`, `error.rs` | Data-dir resolution; shared error type |

## Data flow (one bridge)

```
input (CLI file/stdin/source, UI paste, QR/file import)
  → parse_bridge_lines / parse_bridge_line     (S0: strict, typed invalid/unsupported)
  → scan: S1 probe (direct TCP, or TLS to each front target)
          + optional S2 deep obfs4 handshake
     or verify: isolated tor S2L/S3/S4         (CLI `verify`; UI screen is P4)
  → ScanResult / VerifyRecord (evidence + typed failure code, redacted detail)
  → store.record_run (every eligible probe; cancelled/unsupported/unparsed
     tallied in the run but excluded from statistics)
  → reliability query (Wilson lower bound, Library = ≥1 real success)
  → CLI/UI counts, plain/torrc/JSON/QR export
```

Safety caps (SPEC §10/T11) wrap both scan and verify: by default at most
12 candidates, 2 concurrent, 250 ms jitter, stop after 3 successes
(scan) / 3 VERIFIED (verify); skipped candidates get a `Cancelled`
outcome with no evidence. Exceeding the caps requires explicit consent
(CLI `--full-scan`, UI checkbox + warning).

## Verification stages (SPEC §7)

S0 parse → S1 reachability (REACHABLE, **not** verification) → S2 transport
handshake (ORCONN CONNECTED through the PT; SOCKS success never counts, T2)
→ S2L circuit first hop matches the bridge fingerprint → S3 isolated tor
bootstraps to 100% through this one bridge (BOOTSTRAPPED) → S4 real data
over a circuit (`IsTor` + payload bytes; only this earns VERIFIED) → S5
S4 again ≥10 min later in a later session (STABLE, **not implemented** in
the Rust engine; the Termux script implements `--recheck` by design,
HARDWARE-PENDING). Full detail: `docs/VERIFICATION.md` and the generated
matrix in `docs/TRANSPORT-SUPPORT.md`.

The isolated-tor design (one fresh tor per bridge): unique owner-only
DataDirectory deleted on every exit, `SocksPort`/`ControlPort` on
`127.0.0.1:auto`, `ControlPortWriteToFile`, cookie authentication +
SAFECOOKIE (server hash verified before the client hash is sent),
`UseBridges`, exactly one `Bridge` line (control characters rejected — no
torrc injection), `ClientTransportPlugin … exec <space-free path>` (never
quoted, T4; paths with spaces/Persian characters are copied into the work
dir), `SafeLogging`, `AvoidDiskWrites`, `__OwningControllerProcess` +
`TAKEOWNERSHIP`, own `-f`/`--defaults-torrc` files. Bootstrap events are
parsed by key (T6); the SOCKS port comes from
`GETINFO net/listeners/socks` (T7). S4 uses unique SOCKS credentials per
attempt and hostname-in-SOCKS (socks5h, T8 — no local DNS, system proxies
ignored).

## Shells

- **CLI** (`crates/bridgehop-cli`): `scan`, `sources`, `history`, `export`,
  `capabilities`, `verify`, `doctor`. JSON on stdout, diagnostics on
  stderr, documented exit codes (`verify` 0 = ≥1 VERIFIED, 1 = none,
  2 = error; `doctor` 0 = tor present, 1 = missing, 2 = error). Shares the
  app's engine and database. CLI Ctrl-C cancellation is still open (F2).
- **Tauri app** (`src-tauri`): thin command/event layer (`commands.rs`,
  run-id cancel registry in `state.rs`). Strict CSP in `tauri.conf.json`;
  `open_external` accepts https URLs only (D20). Android uses the same
  shell (`org.bridgehop.app`); desktop-only pieces (native file dialogs,
  deep verify spawning PT clients) are compiled out on Android. The app
  crate is NOT RUN locally in the dev container (gdk-3.0 absent, BLOCKED)
  and its CI coverage depends on the owner-applied workflows (D12).
- **UI** (`ui`): SvelteKit/Svelte 5 static SPA, Tailwind, 8 locales
  (en, de, fr, ru, zh, fa, azb, ckb) with a parity gate
  (`ui/scripts/check-locales.mjs`, currently 8×147 keys). Scan progress
  events are buffered and flushed every 100 ms (D17); list virtualisation
  is still open.
- **Termux autopilot** (`scripts/termux/bridgehop-termux.sh`): bash state
  engine for install → login → signing key → secrets → backup → CI build →
  watch → download → verify → report, plus `--test-bridges`/`--recheck`
  real bridge tests on the phone. Bash because no Rust CLI cross-compile
  for Termux is provided yet. SIMULATED-verified (103/103 hermetic suite);
  HARDWARE-PENDING on a real phone. See `docs/TERMUX.md`.

## Persistence

SQLite at `<data-dir>/bridgehop.db` (bundled, statically linked), schema
`user_version = 2`, WAL + foreign keys + `busy_timeout`. Source-list cache
is a separate file store with atomic writes and a 7-day freshness TTL;
stale cache is served offline and labelled stale. Detail:
`docs/DATABASE-MIGRATIONS.md`.

## Release pipeline (designed, owner-apply)

`.github/workflows/{ci,release,nightly}.yml` were rewritten for K1–K10
(SHA-pinned actions, least-privilege permissions, signed-only Android,
`SHA256SUMS`/SBOM/attestation, draft releases) but are **BLOCKED /
OWNER-APPLY**: the GitHub App lacks the `workflows` permission, so they
have not been pushed and their CI execution is UNVERIFIED. Tor/lyrebird
packaging for Android/desktop bundles (K7/K8) is NOT-PRESENT; `verify`
needs runtime `tor` (+ `lyrebird`) binaries, found via `--tor`/`--pt` or
`doctor`.
