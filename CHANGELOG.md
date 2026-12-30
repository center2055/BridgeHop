# Changelog

All notable changes to BridgeHop. Format loosely follows Keep a Changelog.
Versions are taken from the repository (`Cargo.toml` workspace version and
`src-tauri/tauri.conf.json`); no release is claimed here that the tree does
not evidence.

## [Unreleased] — branch `feat/bridgehop-spec-p0-p1` (PR #1)

Work against `docs/SPEC.md`, phases P0–P5 (feasible remainder).
**Not released, not merged.** Remaining blockers are listed in
`PROGRESS.md` / `docs/TRACEABILITY.md` (owner-apply workflows, live S4,
phone/Iran).
Nothing in this section is LIVE-NETWORK-VERIFIED, and no bridge is labelled
VERIFIED by any run recorded so far (see `docs/LIVE-TESTING.md`).

### P0 — baseline and audit

- Phase 0 baseline with real command outputs (`docs/baseline.md`):
  `main` @ `c929ff4`, workspace version **1.2.14** (the spec's claimed
  v1.2.15 state is UNVERIFIED from this checkout).
- `AUDIT.md`, `docs/SPEC.md`, `docs/TRACEABILITY.md`, `docs/DECISIONS.md`:
  defect register D1–D25/E1–E3, traps T1–T14, requirement → code → test →
  evidence mapping.

### P1 — correctness and safety fixes (D1–D25, E1–E2 partial)

- Reliability honesty (D1): every eligible probe (success **and** failure)
  is recorded; Library lists only bridges with ≥1 real success; ranking by
  Wilson lower bound (z = 1.96), then latency. Cancelled/unsupported/
  unparsed probes are excluded from statistics (D13/D22).
- Typed verdict everywhere (D3): a deep-verify failure is never "working"
  in core, CLI, UI, or SQL. TLS failure is never "Fronted" (D4); explicit
  front ports are honoured (D6).
- Front-target model (D5): connect host, SNI, HTTP Host, and port are
  separate; every front is tried; meek `targets=` groups and webtunnel
  `addr=`/`servername=` are split correctly. A cheap-probe failure is
  labelled inconclusive and never eliminates a candidate (T3).
- Strict tokenised parser (D7/D14): exact-token endpoints, reject-not-
  truncate, unknown transports preserved (never silently vanilla),
  fingerprint/`iat-mode`/cert-charset/duplicate-parameter validation,
  `invalid_reason` recorded. Persian/Arabic digits, bidi/zero-width marks,
  Telegram paste artefacts, and the `meek_azure` alias are normalised (D15).
- Case-preserving `stable_id` and source dedupe by identity (D21).
- Safety caps by default (T11): 12 candidates, 2 concurrent, 250 ms jitter,
  stop after 3 successes; skipped candidates are `Cancelled`, evidence-free.
  Full scans need explicit consent (CLI `--full-scan`; UI checkbox with an
  ISP-visibility warning in all 8 locales).
- Redaction (T14): fronts/SNIs, URLs, certs, IPs, fingerprints, and paths
  are redacted item-by-item in details, `Debug`, and CLI history; explicit
  exports remain unredacted.
- Deep-verify hardening (D8/T13): PT-arg escaping, UTF-8-safe splitting,
  no-auth selection rejected when args are required, unique owner-only
  state dir, bounded stderr drain, 30 s floor, cert required.
- Staggered multi-address DNS with the winner recorded (D23); one absolute
  per-probe deadline with per-stage caps (D24).
- Sources/cache: cache never shrinks (D2), 8 MiB cap, only valid bridge
  lines kept, atomic writes (D10), 7-day freshness TTL with age/stale shown
  in CLI and UI (D16).
- Store (D11): WAL, `foreign_keys = ON`, `busy_timeout = 5000`,
  `user_version = 2`, additive-only migration (see
  `docs/DATABASE-MIGRATIONS.md`).
- UI: strict CSP and https-only `open_external` (D20, CSP runtime
  UNVERIFIED — app not built in the dev container); QR export wired into
  Scan and Library (D19); progress events batched at 100 ms (D17,
  virtualisation still open); all 8 locales complete with a parity gate
  in CI (D18). README overclaims corrected to honest S1/S2 language.
- Run-id cancel registry so an old scan cannot clear a new scan's token
  (D9, partial: events still carry no run ID).

### P2 — release pipeline, Termux autopilot, capability matrix

- D25 capability registry in core; CLI `capabilities` (table/JSON/Markdown);
  generated `docs/TRANSPORT-SUPPORT.md`; UI "reachable ≠ verified" note in
  8 locales (147 keys).
- Termux autopilot written from scratch (`scripts/termux/`, `docs/TERMUX.md`):
  V1–V6 by design (signer agreement, published-release immutability, run and
  asset binding, honest fakes with real `jq`, one signer + authenticated
  backup). Hermetic suite: **103 passed / 0 failed** locally (SIMULATED);
  shellcheck NOT RUN locally; phone/Termux HARDWARE-PENDING.
- Supply chain (E2/G2): `cargo update`, rusqlite 0.41 (CVE-2026-119375),
  `deny.toml`; `cargo deny check` exit 0 locally. MSRV is now 1.89.
- Workflows rewritten (K1–K6/K9/K10: `ci`/`release`/`nightly`, SHA-pinned
  actions, least-privilege permissions, signed-only Android, `SHA256SUMS`,
  SBOM, provenance attestation, draft releases) and the Python Android
  signing patch replaced with bash. **OWNER-APPLY / BLOCKED:** the GitHub
  App lacks the `workflows` permission (403), so the workflow files
  (commit `d2e8740`) cannot be pushed by the agent; APK/CI execution of the
  new workflows is UNVERIFIED. See `docs/TROUBLESHOOTING.md`.
- `docs/ANDROID-DISTRIBUTION.md` (K9/K10): sole Tauri Android path,
  `org.bridgehop.app`, upgrade/data-preservation guarantees, and the
  UNVERIFIED Android developer-verification decision space. No identity or
  package registration has been performed.
- Windows CI hardening after run 52781625884 (windows-latest Test step
  FAILURE, root cause UNVERIFIED — logs need sign-in): ephemeral-port-reuse
  guard, accept-and-close listener loops, 5 s loopback test timeouts,
  unique-temp cache save with Windows rename fallback. Assertions unchanged.

### P3 — isolated-Tor verification engine (S0–S4)

- `verify/` in core: S0–S5 evidence model where VERIFIED is unrepresentable
  without a passed S4; typed failure codes; torrc-injection rejection;
  space-free PT path copy (T4, Persian path tested); SAFECOOKIE control
  client (events parsed by key, T6; SOCKS listener from `GETINFO`, T7;
  `PT_LOG`/`PT_STATUS` with 552 fallback); `TAKEOWNERSHIP` + owner-only
  temp dir (RAII cleanup); S4 socks5h data stage (unique credentials,
  `IsTor` check, payload + fallback target, stall offset); ranking
  decay/Thompson/quarantine as pure functions (not yet integrated, P4).
- CLI `verify` (safety caps 12/2/jitter/stop-after-3-VERIFIED, JSON on
  stdout, exit 0/1/2) and `doctor`.
- Censor simulator + false-positive trap suite + fake control/PT tests
  (SIMULATED, loopback, exact failure codes, incl. 16 KiB cut =
  `data_stall(16384)`).
- REAL-PT run against Tor Expert Bundle 16.0.4 (tor 0.4.9.18 + lyrebird,
  tarball sha256 verified; sums-file signature NOT verified). Found and
  fixed a SAFECOOKIE HMAC construction bug. obfs4 →
  `bootstrap_stall(2,conn_done_pt)`; snowflake →
  `bootstrap_stall(10,conn_done)`. The dev environment's egress is
  HTTP-proxy-only, so a live S4 pass is UNVERIFIED here (G7);
  phone/Iran is HARDWARE-PENDING (G8). Evidence: `docs/VERIFICATION.md`,
  `docs/LIVE-TESTING.md`.

### Known limitations carried forward

- S5 (STABLE) not implemented; A4–A11 mostly open; D2/D8/D9/D10/D11/D17/
  D20/D21/D22 partials remain (see `docs/TRACEABILITY.md`).
- Update check still points at upstream `center2055/BridgeHop` releases,
  not this fork — owner decision pending (AUDIT F7, `docs/DECISIONS.md`).
- CLI Ctrl-C cancellation (F2) still open.

## [1.2.14] — version in tree at Phase 0 baseline

Workspace and Tauri version at `main` @ `c929ff4` on 2026-12-30. This
changelog makes no claim about when or whether 1.2.14 was published; the
spec's v1.2.15 "HopForge" claim is UNVERIFIED from this checkout
(`docs/baseline.md`).

### P4/P5 — ranking integration, UI verify, advanced, docs

- Store schema v3 (additive, pre-migration file backup): verify records,
  per-network labels, quarantine + Thompson candidate ordering enforced
  in CLI/app verify, VERIFIED-only export with test time/network label.
- S5 STABLE promotion and warm re-check (cached directory data only).
- UI Verify page: S0–S5 timeline, plain-words failure explanation,
  safety-cap consent, doctor panel, verified-only copy; 8 locales
  (190 keys, parity gate), RTL preserved. Tauri app build UNVERIFIED
  locally (gdk-3.0 absent); UI check/build 0/0.
- Advanced: flight recorder export/replay (A3), control hosts (A5),
  doctor improvements + panic wipe (A12), Ed25519 signed offline packs
  (A11), loopback connect forwarder with health-checked failover (A9
  partial — launching/managing upstream tors not yet automated).
- Hermetic lab with a real local obfs4 bridge: HANDSHAKE_OK with the
  correct cert, FAILED with a wrong cert (see docs/VERIFICATION.md).
- Deliverable docs §18 and §17 self-audit (deadline-panic guard,
  visible store errors). Gates: 111 tests passed / 1 live ignored,
  clippy -D warnings clean, cargo deny ok, Termux suite 103/103.
