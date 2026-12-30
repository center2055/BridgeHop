# Test results

Exact recorded numbers, by milestone, from `docs/baseline.md`,
`PROGRESS.md`, and `docs/TRACEABILITY.md`. Nothing is rounded up and
nothing NOT RUN is presented as passed. Labels: VERIFIED (command output
in the dev container), SIMULATED (loopback fakes/simulator),
LIVE-NETWORK-VERIFIED (none yet), UNVERIFIED, BLOCKED, NOT RUN,
HARDWARE-PENDING.

Environment (Phase 0, VERIFIED by command output): Linux x86_64
(kernel 7.0.0), 4 CPUs, ~7.8 GiB RAM, rustc/cargo 1.101.0, node v24.22.1 /
npm 10.9.4, gh 2.102.0. At baseline: tor NOT_INSTALLED, lyrebird
NOT_INSTALLED, java NOT_INSTALLED, Android SDK/NDK absent, cargo-deny
absent. Checkout `main` @ `c929ff4`, version 1.2.14; branch
`feat/bridgehop-spec-p0-p1`.

## Baseline — before any fix (P0)

| Command | Exit | Result |
|---|---|---|
| `cargo fmt --all --check` | 0 | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 101 | BLOCKED: `gdk-sys` build fails, `gdk-3.0` pkg-config absent (Tauri desktop deps), not a code warning |
| `cargo clippy -p bridgehop-core -p bridgehop-cli --all-targets --all-features -- -D warnings` | 0 | clean |
| `cargo test --workspace --all-features` | 101 | BLOCKED, same gdk-3.0 absence |
| `cargo test -p bridgehop-core -p bridgehop-cli --all-features` | 0 | **43 passed, 0 failed, 1 ignored** (pre-existing live-network collector test `sources::tests::fetch_obfs4_from_collector_live`) |
| `cargo deny check` | NOT RUN | cargo-deny not installed |
| `npm ci` (root) / `npm --prefix ui ci` | 0 / 0 | ok / 73 packages |
| `npm --prefix ui run check` | 0 | svelte-check 0 errors, 0 warnings |
| `npm --prefix ui run build` | 0 | built, adapter-static wrote `ui/build` |

Feature matrix locally: {core, cli} × {default, all-features} plus UI.
Tauri app crate NOT RUN locally; CI also excluded `bridgehop-app` from
clippy/test at baseline (D12).

## After P1 fixes (milestone 1 snapshot in `docs/baseline.md`)

```
cargo fmt --all --check                                            exit 0
cargo clippy -p bridgehop-core -p bridgehop-cli --all-targets \
             --all-features -- -D warnings                         exit 0
cargo test -p bridgehop-core -p bridgehop-cli --all-features       exit 0
  62 passed, 0 failed, 1 ignored (same pre-existing live test)
npm --prefix ui run check:locales   8 locales × 143 keys, parity OK
npm --prefix ui run check           0 errors, 0 warnings
npm --prefix ui run build           exit 0
CLI smoke (stdin, JSON): unknown transport -> unsupported,
  999.1.1.1:80 -> unparsed/invalid endpoint, 127.0.0.1:9 -> unreachable/refused
```

## Milestone 2 — remaining P1 (gate results from `PROGRESS.md`)

- fmt exit 0; core+cli clippy `-D warnings` exit 0.
- Tests: **75 passed / 1 pre-existing live ignored**.
- UI check/build: 0 errors / 0 warnings. Locale parity: **8×146 OK**.
- cargo deny: NOT RUN (not installed). Workspace clippy/test incl. Tauri
  app: BLOCKED locally (gdk-3.0 absent).

## Milestone 3 — P2 pipeline + Termux + D25

- PR #1 live (P0/P1 pushed). CI run **52781625884**: ubuntu Rust OK,
  macos-26-intel OK, Front end OK, **windows-latest Test step FAILURE**
  (logs need sign-in; root cause UNVERIFIED). Windows hardening commit
  `0b6a149` followed; assertions unchanged.
- Local gates: fmt 0; core+cli clippy `-D warnings` 0; tests
  **79 passed / 1 pre-existing live ignored**; **`cargo deny check`
  exit 0** (advisories/bans/licenses/sources ok; rusqlite 0.41 for
  CVE-2026-119375; 5 transitive Tauri GTK/zbus advisories ignored with
  reason+expiry in `deny.toml`); UI check/build 0/0; locale parity
  **8×147**; Termux hermetic suite **103 passed / 0 failed** (fake `gh`
  executing real `jq`; SIMULATED).
- Workflow YAML validated (js-yaml); greps: no hard-coded tag, no Python,
  all 39 `uses:` SHA-pinned. Workflow execution UNVERIFIED — OWNER-APPLY
  (GitHub App lacks `workflows` permission, 403). Shellcheck NOT RUN
  locally (absent; CI job added). APK NOT RUN.

## Milestone 4 — P3 isolated-Tor engine

- Local gates: fmt 0; clippy core+cli `-D warnings` 0; tests
  **103 passed / 1 pre-existing live ignored**; cargo deny 0; UI
  check/build 0/0; locales 8×147; Termux suite 103/103.
- SIMULATED coverage added: censor simulator (DNS poisoning, TCP
  refused/timeout, reset after ClientHello/SNI block, stall after N
  bytes, throttling), trap suite (open port ≠ bridge, HTTPS site as
  webtunnel, meek error page, wrong cert/fingerprint, snowflake
  SOCKS-ok/broker-dead, 16 KiB cut → `data_stall(16384)`, captive portal
  `IsTor=false`, imported tested list, network off, VPN flag), fake
  control port (SAFECOOKIE + impostor rejection), fake PT
  (CMETHOD-ERROR early exit, stderr flood). All loopback, exact failure
  codes asserted.
- REAL-PT run (partial): Tor Expert Bundle 16.0.4 (tor 0.4.9.18 +
  lyrebird), tarball sha256 verified against
  `sha256sums-signed-build.txt` (sums-file signature NOT verified).
  obfs4 → `bootstrap_stall(2,conn_done_pt)`; snowflake →
  `bootstrap_stall(10,conn_done)`. No S4 pass — environment egress is
  HTTP-proxy-only. See `docs/LIVE-TESTING.md`.

## Gate summary (SPEC §16, as of milestone 4)

| Gate | Status |
|---|---|
| G1 fmt/clippy/tests whole workspace | PARTIAL: core+cli green; workspace incl. app BLOCKED locally (gdk) |
| G2 cargo deny | FIXED locally: exit 0, exceptions justified in `deny.toml` |
| G3 UI check+build, locale parity | FIXED locally: 0/0, 8×147 |
| G4 simulator + hermetic lab + trap suite | PARTIAL: simulator/trap/fake-PT/control PASS (SIMULATED); hermetic real lyrebird+bridge lab NOT RUN |
| G5 Termux suite + shellcheck | PARTIAL: suite 103/103 local; shellcheck NOT RUN locally (CI job owner-apply) |
| G6 desktop bundles + signed APK in CI | UNVERIFIED: new workflows not applied/run (owner-apply) |
| G7 one real-network S4 with flight record | UNVERIFIED: attempted with real tor/lyrebird; proxy-only egress blocks completion |
| G8 phone Termux run | HARDWARE-PENDING: exact steps in `docs/TERMUX.md` |
| G9 traceability evidence/blockers | This file + `docs/TRACEABILITY.md`; every row has evidence or a stated blocker |

Test-count progression (core+cli, all-features): 43 → 62 → 75 → 79 → 103
passed, always with the same 1 pre-existing live-network test ignored
(labelled, never counted as coverage). No test was deleted to make a
gate pass; the Windows hardening changed test harness behaviour
(timeouts/listener loops), not assertions.

## P4/P5 final gates (2026-12-30, local)

- `cargo fmt --all --check` exit 0
- `cargo clippy -p bridgehop-core -p bridgehop-cli --all-targets --all-features -- -D warnings` exit 0
- `cargo test -p bridgehop-core -p bridgehop-cli --all-features`: **111 passed, 0 failed, 1 ignored** (pre-existing live collector test)
- `cargo deny check`: advisories/bans/licenses/sources ok (exit 0)
- UI: locales 8×190 parity OK; `npm --prefix ui run check` 0 errors 0 warnings; `run build` exit 0
- Termux: `bash -n` ok; test suite **103 passed, 0 failed**; shellcheck NOT RUN (absent)
- Tauri app crate: BLOCKED locally (`gdk-3.0` not found) — app build UNVERIFIED
- Hermetic lab (real tor 0.4.9.18 + lyrebird, loopback obfs4 bridge):
  correct cert → HANDSHAKE_OK S2, bootstrap 30% loading_status stall;
  wrong cert → FAILED bootstrap_stall(2,conn_done_pt); flight replay consistent
- CLI smoke: doctor exit 0 with real tor/lyrebird; panic-wipe without
  `--yes` refuses (exit 1, nothing deleted)
- §17 self-audit: no todo!/unimplemented!/dead controls; one reachable
  `expect` (front deadline) guarded; swallowed store errors made visible;
  remaining unwrap/allow are justified invariants (see TRACEABILITY)
