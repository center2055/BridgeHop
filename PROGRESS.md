# Progress

## Current phase: P0 complete, P1 nearly complete (branch feat/bridgehop-spec-p0-p1)

### Done in milestone 1 (evidence in docs/baseline.md + TRACEABILITY.md)

- Phase 0 baseline with real command outputs; spec/audit/traceability/decisions.
- D1 reliability (store failures, Wilson ranking, Library = real successes).
- D3 typed verdict everywhere (deep-fail never working: core/CLI/UI/store).
- D4 TLS failure ≠ Fronted; D6 front ports honoured.
- D7/D14 strict tokenised parser, Unknown preserved, invalid_reason.
- D13 Cancelled outcome excluded from statistics; D22 final outcome per input.
- D15 Persian/Arabic digits, bidi/ZW, Telegram paste normalisation, meek_azure.
- D18 all 8 locales + parity gate in CI.
- D21 case-preserving stable_id + source dedupe by identity.
- D8/T13 deep-verify safety: escaping, UTF-8 split, no-auth rejection,
  unique owner-only state dir, bounded stderr drain, 30 s floor, cert required.
- D9 run-id cancel registry; D2 cache never shrinks; D10 source validation +
  atomic cache; D11 WAL/FK/busy_timeout/additive migration; D20 CSP + https-only
  open_external; README honesty.

### Done in milestone 2 (remaining P1)

- D5 front-target model (connect host / SNI / HTTP host / port separate;
  every front tried; meek `targets=`; webtunnel `addr=`/`servername=`).
  Client behaviour checked against snowflake/meek/lyrebird official docs.
  T3: cheap-probe failure labelled inconclusive, never eliminates.
- T11 safety caps by default (12 candidates, 2 concurrent, 250 ms jitter,
  stop after 3 successes; skipped = Cancelled). Full scan only with
  explicit consent: CLI `--full-scan`, UI checkbox + warning (8 locales).
- T14 redaction module (every front/SNI item, URL, cert, IP, fingerprint,
  path); detail/Debug/history redacted; explicit exports unredacted.
- D23 staggered multi-address DNS (IPv4/IPv6 interleaved, winner recorded);
  D24 one absolute deadline + per-stage caps.
- D16 source-cache 7-day freshness TTL, age/stale shown in CLI+UI.
- D19 QR export wired into Scan and Library.
- D17 UI progress events batched (100 ms flush; was render+storage write
  per bridge). Virtualisation still open.
- Gates locally: fmt 0, core+cli clippy -D warnings 0, tests 75 passed /
  1 pre-existing live ignored, UI check/build 0 errors/warnings,
  locale parity 8×146 OK.

### Open failures / blockers

- Push/PR BLOCKED: GitHub returned 403 "Resource not accessible by
  integration" on git/trees; branch exists remotely at main. Owner must
  install the GitHub App on ysa-py/BridgeHop, then parent pushes + opens PR.
- Workspace clippy/test incl. Tauri app: BLOCKED locally (gdk-3.0 absent);
  CI excludes app crate (D12) — fix in P2 so PR CI proves it.
- cargo deny: NOT RUN (not installed) — E2/G2.
- Still open: D2/D8/D9/D10/D11/D20/D21/D22 partials, D12/K pipeline,
  D17 virtualisation, D25 capability matrix, T1 private-target blocking,
  T2/T8 (need S3/S4), F2 CLI Ctrl-C, F7 update-check fork decision.
- S2L/S3/S4/S5 isolated-Tor engine, A1–A12, Termux script V1–V6: NOT-PRESENT.
- Real tor/lyrebird, live bridges, Android APK, phone/Termux/Iran:
  NOT RUN / HARDWARE-PENDING. Nothing is labelled VERIFIED.

### Next step

Owner installs GitHub App on the repo → push branch + open PR, watch CI,
fix failures. Then P2 pipeline/Termux, then P3 S3/S4 engine with
simulator + trap suite.
