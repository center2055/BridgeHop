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

### Done in milestone 3 (P2 pipeline + Termux + D25)

- PR live: https://github.com/ysa-py/BridgeHop/pull/1 (P0/P1 pushed).
  CI run 52781625884: ubuntu Rust OK, macos-26-intel OK, Front end OK,
  windows-latest Test step FAILURE (logs need sign-in; root cause
  UNVERIFIED). Windows hardening commit 0b6a149: ephemeral-port-reuse
  guard, accept-and-close listener loops, 5 s loopback test timeouts,
  cache-save unique temp + Windows rename fallback. Assertions unchanged.
- D25 capability registry (core) + CLI `capabilities` + generated
  docs/TRANSPORT-SUPPORT.md + UI honesty note (8 locales, 147 keys).
- Termux autopilot from scratch (scripts/termux/, docs/TERMUX.md):
  V1–V6 by design; test suite 103 passed / 0 failed locally (fake gh
  runs real jq); shellcheck NOT RUN locally (absent; CI job added);
  phone/Termux HARDWARE-PENDING.
- E2/G2: cargo update + rusqlite 0.41 (CVE-2026-119375) + deny.toml;
  `cargo deny check` exit 0 locally. MSRV now 1.89.
- K1–K6/K9/K10 workflows rewritten (ci/release/nightly, SHA-pinned,
  least-privilege, signed-only Android, SHA256SUMS/SBOM/attestation,
  drafts) + Python signing patch replaced with bash (R8) +
  docs/ANDROID-DISTRIBUTION.md. **OWNER-APPLY**: GitHub App has no
  workflows permission (403), so .github/workflows/{ci,release,nightly}.yml
  (commit d2e8740) cannot be pushed by the agent; owner must apply them
  (or grant workflows permission). APK/CI execution UNVERIFIED.
- Gates locally: fmt 0, core+cli clippy -D warnings 0, tests 79 passed /
  1 pre-existing live ignored, cargo deny 0, UI check/build 0/0,
  locale parity 8x147, Termux suite 103/103.

### Next step

Parent pushes non-workflow P2 commits to PR #1 and watches Windows CI.
Owner applies workflow files. Then P3 isolated-Tor S3/S4 engine +
simulator + trap suite.

### Done in milestone 4 (P3 isolated-Tor engine)

- `verify/` in core: S0–S5 evidence model (VERIFIED only after S4),
  typed failure codes, torrc injection rejection, space-free PT path
  copy (T4, Persian path tested), SAFECOOKIE control client (events
  parsed by key T6, GETINFO socks T7, PT_LOG/PT_STATUS with 552
  fallback), TAKEOWNERSHIP + owner-only temp dir RAII, S4 socks5h data
  stage (unique creds, IsTor check, payload+fallback, stall offset),
  ranking decay/Thompson/quarantine pure functions.
- CLI `verify` (safety caps 12/2/jitter/stop-after-3-VERIFIED, JSON
  stdout, exit 0/1/2) and `doctor`.
- Censor simulator + trap suite + fake control/PT tests (SIMULATED,
  loopback, exact codes incl. 16 KiB cut = data_stall(16384)).
- REAL-PT run: Tor Expert Bundle 16.0.4 (tor 0.4.9.18 + lyrebird,
  sha256 verified). Found+fixed SAFECOOKIE HMAC construction bug.
  obfs4 -> bootstrap_stall(2,conn_done_pt); snowflake -> stall(10,
  conn_done). Environment egress is HTTP-proxy-only, so live S4 is
  UNVERIFIED here (G7), phone/Iran HARDWARE-PENDING (G8).
  Evidence: docs/VERIFICATION.md.
- Gates: fmt 0, clippy core+cli -D warnings 0, tests 103 passed /
  1 pre-existing live ignored, cargo deny 0, UI check/build 0/0,
  locales 8x147, Termux suite 103/103.

### Next step

Parent pushes P3 commits to PR #1, watches CI. Owner applies workflow
files. Then P4 (sources/ranking integration, UI verify screen, S5)
and a live S4 run on a direct-egress network / owner's phone.

### Done in milestone 5 (P4+P5 feasible remainder)

- Store v3 (verify records, per-network labels, pre-migration backup),
  quarantine + Thompson candidate ordering enforced, S5 STABLE, warm
  re-check (cached directory data only), VERIFIED-only export.
- UI Verify page (S0–S5 timeline, plain-words failures, safety consent,
  doctor, verified-only copy), 8 locales ×190 keys; Tauri commands
  start_verify/doctor/verified_lines reusing run-id registry. App build
  BLOCKED locally (gdk-3.0 absent) — UNVERIFIED runtime.
- A3 flight export/replay, A5 control hosts, A11 Ed25519 signed packs,
  A12 doctor + panic wipe, A9 loopback connect forwarder (partial:
  upstream tor lifecycle not automated).
- Hermetic lab REAL-PT: local unpublished obfs4 bridge; correct cert
  HANDSHAKE_OK (S2, ORCONN CONNECTED, 30% loading_status stall —
  consensus unreachable via proxy egress), wrong cert FAILED stall(2).
  Engine now records S2 evidence before a bootstrap stall.
- §18 docs complete; §17 audit fixes (deadline panic guard, visible
  store errors); README honesty updated.
- Gates: fmt 0, clippy core+cli -D warnings 0, tests 111 passed /
  1 live ignored, cargo deny 0, UI locales/check/build 0/0,
  Termux 103/103, shellcheck NOT RUN.

### Readiness: REAL-PT-TESTED (partial) — not PRODUCTION-CANDIDATE

Blockers: owner-apply workflow files (App has no workflows
permission) so new CI/APK UNVERIFIED; live S4 UNVERIFIED (proxy-only
egress); phone/Termux/Iran HARDWARE-PENDING; A4/A6/A7/A8 and A9
tor-lifecycle open. Next: parent pushes P4/P5 to PR #1, owner applies
workflows + runs the phone field test, then a live S4 record can
promote readiness.

### Windows CI clippy fix (run 52792077173)

Owner screenshot: failure was the **Clippy step**, not Test —
`unused-mut` + `unused variable buf` at
`crates/bridgehop-core/src/verify/control.rs:458` (`random_32` declared
`buf` unconditionally but only used it under `cfg(unix)`), fatal under
`-D warnings` on windows-latest. Fixed by moving the declaration inside
the `cfg(unix)` block (no `allow()`). Same pattern found and fixed in
CLI pack-key generation: `seed` was only mutated under `cfg(unix)` and
the `cfg(not(unix))` arm returned early, making the write unreachable on
Windows; restructured into cfg-gated `create_pack_seed` helpers (weak
fallback seed for a signing key still refused). Full cfg audit of
crates/ + src-tauri/src/: remaining `cfg(unix/windows/target_os)` sites
use their variables on every platform. Cross-clippy for
x86_64-pc-windows-gnu BLOCKED locally (no mingw headers for ring/
rusqlite C build; apt install hung and was killed) — instead the two
cfg-sensitive shapes were compiled with
`rustc --target x86_64-pc-windows-gnu -D warnings` (metadata only): OK,
and host: OK. Local gates after fix: fmt 0, clippy core+cli
`-D warnings` 0, tests 111 passed / 1 live ignored, cargo deny 0,
UI locales 8×190 parity + svelte-check 0/0, Termux 103/103.
Windows CI green is UNVERIFIED until parent pushes and CI reruns.

### Windows CI test-step hardening (run 52793896345)

After the clippy fix, windows-latest still failed (ubuntu/macOS/front
end green); the Test step was running on Windows for the first time.
Proactive audit of all 112 core/cli tests for Windows semantics
(rename-over-existing, open-file deletion, permissions, symlinks,
backslashes, loopback error kinds, ephemeral reuse, IPv6, process
spawn/kill, temp cleanup, CRLF, case-insensitive FS, timer
granularity). No certain failure found; hazards fixed anyway:
remaining 2 s SOCKS/staggered/control budgets raised to the 5 s
Windows convention; simulator data_stall 300 ms -> 1 s (timer
granularity); dead-port tests verify refusal with bounded setup
retry (ephemeral-port reuse by parallel tests); shared-deadline
front pair 10 s; deadline-test warm-up; SOCKS mock EOF = clean exit;
unique pid+nanos temp dirs; pre-migration backup errors propagated;
connect-forwarder connect-retry instead of fixed sleep;
ensure_space_free_pt_path refuses visibly when the work dir itself
is spaced/non-ASCII (never hand tor a spaced path, T4); Windows
cmd.exe equivalent of the unix fake-PT flood test. Assertions
unchanged, no #[ignore] added. Local gates: fmt 0, clippy core+cli
-D warnings 0, tests 111 passed / 1 live ignored, cargo deny ok,
UI locales 8x190 + svelte-check 0/0, Termux 103/103. Windows CI
green UNVERIFIED until parent pushes + rerun; owner screenshot of
the failing test name would pinpoint any remainder.

## Windows CI root cause found by local reproduction (2026-12-30)

No screenshot needed: zig 0.17.1 (sha256 verified against
ziglang.org index) + cargo-zigbuild cross-compiled core+cli for
x86_64-pc-windows-gnu. Cross-clippy revealed the actual CI
failure, still in the Clippy step: `clippy::large_enum_variant`
on CLI `Command::Verify` — VerifyArgs is 328 bytes on Windows
(under the threshold on Linux). Fixed by boxing the variant;
windows clippy --all-targets -D warnings now exit 0.

Full windows-gnu test suite then run under Wine 12.0-rc2
(LANG=C.UTF-8): initially 109 passed / 2 failed —
`sim_throttling_still_completes_below_stall` (DataStall after all
4096 bytes: fetch waited for EOF instead of honouring
Content-Length; fixed in production code) and the Persian-path
test (Wine locale artifact, passes with UTF-8 locale; real
Windows is Unicode-native). After the fix: **111 passed / 0
failed / 1 ignored under Wine**, CLI tests 0/0. Local gates:
fmt 0, clippy -D warnings 0, tests 111, deny ok, UI check/build
0, locales 8x190, Termux 103/103. Commit 333efdb. Windows CI
green still UNVERIFIED until parent pushes + rerun, but both
the clippy and test steps are now reproduced green locally for
the Windows target.

### Remaining-open sweep (after PR #1 CI all-green)

- A4 cut/throttle profiler: byte-curve classifier (slow / stalled-at-N /
  reset / delayed-cut) wired into S4 records; consented larger payload
  (8 MiB cap) + 5-min soak in `verify` CLI.
- A6 parameter lab: one-parameter variants (front/url/servername/
  utls-imitate), cap 12, never eliminates on cheap probe; `param-lab`
  CLI dry-run default, `--run --consent` verifies.
- A7 country hints: Moat circumvention/settings client (shapes verified
  vs Tor Browser + rdsys), consent-gated, 7-day cache, local results
  win; `country-hints` CLI. Offline tests only; live fetch UNVERIFIED.
- D17 virtualised scan list; D9 mount-restore via backend scan snapshot
  + run-id events (stale events dropped, Stop state restored).
- A9 managed connect: isolated tor per bridge with health checks,
  failover and backoff restarts (`connect --bridges`); external
  `--socks` mode kept. Real-tor managed run UNVERIFIED (no bundle).
- A8 Arti evaluated and deferred with evidence (DECISIONS #9):
  506-package tree, cargo deny fails, pre-1.0 APIs. NOT-PRESENT.
- Gates: fmt 0, clippy core+cli -D warnings 0, tests 121 passed /
  1 live ignored, cargo deny ok, UI locales 8x190 check/build 0/0,
  Termux 103/103. Windows-gnu clippy NOT RUN (zig absent); PR CI is
  the Windows proof after parent push.

### Spec remainder sweep (§9.2/§9.3/§14/§15, A1/A10, K7/K8, shellcheck, owner-apply)

- §9.3 diagnosis: pure hypothesis classifier + `diagnose --consent`
  CLI; never certainty, evidence/counter-evidence, HYPOTHESIS_ONLY.
- §9.2 sources: parallel routes under one deadline, per-source
  status, empty/stale labelled failure, verified-bridge route =
  labelled Unsupported stub; live URL check in docs/SOURCES-CHECK.md
  (Statically unreliable, obfs4_ipv6_tested empty everywhere,
  meek.azureedge.net empty reply — labelled, not substituted).
- §15 property tests: 16 deterministic seeded tests, zero new deps;
  3 real bugs found+fixed (unhex panic, normaliser idempotence,
  SOCKS arg split >255B).
- §14 bench: measured at 10/100/1k/10k in docs/TEST-RESULTS.md;
  select_candidates hotspot fixed (rank 238ms→23ms at 10k).
- A10 standby pool + `connect --standby` CLI wiring (opt-in, warning,
  per-network ordering); A1 S2L live capture + tor-proto evaluation
  (DECISIONS #11, PARTIAL).
- K7/K8 packaging scripts (pinned bundle 16.0.4, sha256 + fail-closed
  signature, 16KB alignment check) UNVERIFIED until CI/device.
- ShellCheck 0.12.0 run: 23 Termux findings fixed, all scripts clean,
  suite 103/103. Owner-apply bundle verified (patch applies to fresh
  main, byte-identical workflows).
- Gates: fmt 0, clippy -D warnings 0, tests 165+16 passed/1 ignored,
  deny ok, UI 8×190 check/build 0/0, Termux 103/103, shellcheck 0.

### Final microscopic sweep (D2/D8/D10/D11/D15/D20/D21/D22/T1/T5/A12)

- D2/D10/D21 sources: per-transport success/cache merge-stale,
  freshest-valid mirrors (Last-Modified + grace), redirect policy
  (max 5, https downgrade refused), streamed body cap, consented
  Moat circumvention/builtin refresh wired to
  `sources --refresh-builtins --consent`, concurrent groups.
- D8/D22/T1/T5 scan: CMETHOD discovery for obfs4/snowflake/meek/
  webtunnel with typed unsupported, process-tree kill (unix pgid /
  windows taskkill /T), bounded queue + fixed workers, post-DNS
  SSRF/private-target blocking, torrc addr:port collapse + report.
- D11/D15/A12/D20: transactional migration framework with rollback
  test, UI import normalisation diff (8 locales x211), discreet
  mode + data budget + opt-in in-app background re-check (defaults
  off), CSP/capabilities config validation test (runtime UNVERIFIED).
- TRACEABILITY consolidated to one current row per ID: 86 IDs =
  64 FIXED (74.4%), 18 PARTIAL, 1 NOT-PRESENT (A8 Arti),
  2 UNVERIFIED (G6/G7), 1 HARDWARE-PENDING (G8). Every remaining
  blocker is external: owner workflow-apply, live S4, phone/Iran.
- Gates: fmt 0, clippy -D warnings 0, 201+16 tests passed/1 ignored,
  cargo deny ok, UI 8x211 check/build 0/0, Termux 103/103,
  shellcheck 0.

### Advanced intelligence A13–A20 (owner request: strongest/most precise)
- New `verify/intelligence.rs`: adaptive calibration (p95 stage
  durations tighten timeouts inside spec caps, concurrency ≤2),
  diversity selector (transport//16/front/fingerprint spread),
  consensus cross-check (majority/outliers/Jaccard, fake-control
  SIMULATED, live UNVERIFIED), privacy-preserving network
  fingerprint + change detection, anomaly signatures (fixed-byte
  cut / periodic reset / slow-loris drip), signed-pack import
  (file/QR, expiry, revocation, trusted signers), re-check planner
  (opt-in, quarantine/budget/jitter), resolver comparison
  (system vs DoH, fake-resolver tests, consent-gated live CLI).
- Store: stage-duration samples + recheck candidates. CLI:
  `calibrate`, `pack-import`, `recheck-plan`, `resolver-compare`,
  `verify --diverse/--calibrate`. UI: intelligence card, 8 locales
  x213 keys parity.
- Gates: fmt 0, clippy -D warnings 0, tests 209 unit + 16 property
  passed/1 live ignored (one unexplained single-test failure in the
  first full run; two subsequent full runs green — flake suspected,
  not reproduced), cargo deny ok, UI check/build 0/0, Termux
  103/103. ShellCheck NOT RUN this milestone (binary absent;
  scripts unchanged). TRACEABILITY now 94 IDs: 72 FIXED (76.6%),
  18 PARTIAL, 1 NOT-PRESENT, 2 UNVERIFIED, 1 HARDWARE-PENDING.

## CI watch 2026-12-30 (run 52824978872, head 2fc265d)
- windows-latest success, ubuntu-latest success, Front end success,
  macos-26-intel FAILURE at Test step (exit 101; logs sign-in only).
- Audit fix (no weakened assertions): deterministic barrier-based
  concurrency test (was wall-clock race), no_proxy test client,
  lazy system-proxy client, raised slow-runner budgets, verified-
  refused dead ports, full request-head mock reads, cache lock
  budget + contention test, unique temp names, and a CI panic-hook
  diagnostic emitting ::error:: with the failing test name.
- Local gates after fix: fmt 0, clippy -D warnings 0, tests
  211 core + 16 CLI passed/1 live ignored. macOS green UNVERIFIED
  until parent pushes and CI reruns; annotation will name any
  remaining failing test.

## Local dynamic AI + most-real testing (A21–A29, 2026-12-30)
- Core `verify/ai.rs`: pure-Rust regularised logistic regression
  (31 features, fixed-seed GD, train/val split, Platt calibration,
  intervals, labelled spec-prior cold start), explainability,
  active learning (cap 12, quarantine-safe), drift detection.
  Store schema v4 additive (ai_model/ai_settings); panic-wipeable;
  disable wipes model. No cloud/telemetry; predictions never verdicts.
- DYNAMIC (owner request): online SGD update after EVERY verify
  result (CLI + app, persisted), context weights per transport /
  hashed network / time bucket with shrinkage, live re-ranking
  during runs (batches <=2), dynamic timeout/concurrency adaptation
  inside caps, drift refresh with rollback, exploration balance
  [0.10,0.60]. Tests prove prediction shifts, ordering changes, caps.
- Most-real testing: multi-round S4 default 3 (fresh circuit/round,
  IsTor + HTTPS + HTTP probe, DNS-through-Tor, per-round profile
  class, p50/p95/jitter), STABLE tightened (>=2 ok, >=2/3),
  circuit guard/middle/exit paths + diversity, comparative report
  within equal level only (CLI `compare`).
- CLI `ai train/predict/explain/status/set-enabled`, `verify --ai
  --rounds`; UI AI card + rounds/dynamic controls, 8 locales x264.
  Tauri ai_* commands (runtime UNVERIFIED locally, gdk absent).
- Gates: fmt 0, clippy core+cli -D warnings 0, tests 224 unit +
  16 property passed/1 live ignored, cargo deny ok, UI locales
  8x264 + check/build 0/0, Termux 103/103. CLI smoke: spec_prior
  webtunnel p=0.33 vs vanilla p=0.11 with plain-words features.
  Live S4/AI ordering UNVERIFIED (proxy egress); phone
  HARDWARE-PENDING. TRACEABILITY 103 IDs: 81 FIXED (78.6%).

## Final microscopic bug/warning hunt (2026-12-30)
- Fixed reachable panics: built-in source tasks no longer `expect`
  (missing pool = skipped outcome), CLI scan-task join and semaphore
  acquire fail gracefully, JSON serialization errors are reported not
  panicked, AI tie-break no longer unwraps.
- Fixed dead explainability: `verify.feature.*` locale keys existed
  in 8 languages but the UI never rendered them; added Tauri
  `ai_explain` command + Verify-page prediction explanation list
  (8 locales now 267 keys, parity OK) and corrected stale core
  comments naming the wrong key path.
- Gates: fmt 0, clippy core+cli --all-targets -D warnings 0,
  224 unit + 16 property tests passed / 1 live ignored, cargo deny
  ok, UI check/build 0/0, Termux 103/103, bash -n clean.
  ShellCheck NOT RUN (binary absent; scripts unchanged).
  Tauri crate compile UNVERIFIED here (no gdk-3.0; rustfmt-clean,
  CI covers it). No TODO/FIXME/todo!/unimplemented! in production
  code; remaining expect/unwrap are documented-infallible.
  Security grep: no hardcoded secrets, no secret argv, loopback-only
  binding enforced.

## Termux field-test fixes (2026-12-31)
- Phone evidence: doctor ok gh/git/openssl/keytool/apksigner/aapt/jq/
  curl/unzip/zip/tar/sha256sum/cmp/base64/zipalign; readelf MISSING
  despite binutils 2.47; tor/lyrebird absent; gh unauthenticated;
  earlier git broken by libcrypto.so.4 linkage.
- Fixes: llvm-readelf fallback everywhere readelf used (doctor,
  16 KB alignment; bootstrap installs `llvm`, BRIDGEHOP_READELF
  override); doctor exact pkg fix per tool incl.
  `pkg install -y tor lyrebird`; --test-bridges bootstrap installs
  tor+lyrebird individually, obfs4proxy fallback candidate (obfs4
  only, else UNSUPPORTED); device-login step guidance
  (github.com/login/device, recommended credential-helper, never
  paste token) + Ctrl-C exit 130 resume hint; broken-linkage
  preflight (git/openssl/gh) with automatic repair
  (pkg update/upgrade, reinstall openssl git, termux-change-repo).
- Gates: bash -n clean, Termux suite 132/132 (29 new field
  assertions). ShellCheck NOT RUN (binary absent). No Rust touched.
  Completed phone bridge test/publish still HARDWARE-PENDING.
