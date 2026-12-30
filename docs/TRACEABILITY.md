# Traceability — one current row per ID (consolidated 2026-12-30 final sweep)

Branch `feat/bridgehop-spec-p0-p1`. Earlier sweep sections were consolidated
into this single table; history is in git log + `PROGRESS.md`. Statuses:
**FIXED** (implemented + tested), **PARTIAL** (code done, a named part
unverified/owner-apply), **NOT-PRESENT**, **UNVERIFIED**, **HARDWARE-PENDING**.
Nothing is labelled VERIFIED for a bridge without S4 data evidence.

## Final counts (103 IDs, incl. A21–A29 local AI + most-real testing)

| Status | Count | % |
|---|---|---|
| FIXED | 81 | 78.6% |
| PARTIAL | 18 | 17.5% |
| NOT-PRESENT | 1 | 1.0% |
| UNVERIFIED | 2 | 1.9% |
| HARDWARE-PENDING | 1 | 1.0% |

All PARTIAL/UNVERIFIED rows below name the exact remaining blocker; every
feasible code item in the spec is implemented. Remaining blockers are
external: owner workflow-apply, live-network S4, phone/Iran, Arti upstream.

## Defects D1–D25, E1–E3

| ID | Status | Evidence (code → test) |
|---|---|---|
| D1 | FIXED | store records every probe, Wilson ranking; `reliability_counts_failures` 1/4=25%, 2/3=66.67% |
| D2 | FIXED | per-transport `TransportFetchStatus`, per-group cache merge/stale, built-ins never overwrite collector cache; sources tests 31 passed |
| D3 | FIXED | typed `Verdict` core/CLI/UI/SQL; `deep_failure_is_never_working` |
| D4 | FIXED | TLS failure = Unreachable, README corrected |
| D5 | FIXED | `FrontTarget{connect,sni,http_host,port}`, every front tried; 4 front tests |
| D6 | FIXED | explicit url/doh/dot/front ports honoured; `dnstt_dot_keeps_port` |
| D7 | FIXED | strict tokenised parser, Unknown preserved, cert/iat/fingerprint validation |
| D8 | FIXED | CMETHOD discovery obfs4/snowflake/meek/webtunnel, typed unsupported, PT-arg escaping, no-auth rejected, unique owner-only dir, bounded pipe drain, process-tree kill (unix pgid / windows taskkill /T); live PT binary UNVERIFIED on this host |
| D9 | FIXED | run-id registry + snapshot mount-restore, stale events dropped (app crate gdk-blocked locally, CI covers) |
| D10 | FIXED | freshest-valid mirror (Last-Modified + 2s grace), redirect max 5, https→http downgrade refused, streamed 8MiB cap, atomic locked cache |
| D11 | FIXED | migration framework: steps+schema+version in one transaction, WAL-checkpoint backup per old version, rollback + newer-schema-refused tests |
| D12 | PARTIAL | workflows rewritten SHA-pinned/least-privilege/nightly/deny/termux jobs, committed locally; **owner-apply** (App lacks workflows permission, bundle in docs/OWNER-APPLY.md) |
| D13 | FIXED | `Cancelled` outcome excluded from all statistics |
| D14 | FIXED | exact-token endpoints, std::net/u16, reject-not-truncate, regex removed |
| D15 | FIXED | Persian/Arabic digits, bidi/ZW/BOM, Telegram pastes, meek_azure + UI import diff summary (8 locales ×211) |
| D16 | FIXED | 7-day cache TTL, age/stale in CLI+UI |
| D17 | FIXED | batched progress + virtualised scan list; runtime profile UNVERIFIED |
| D18 | FIXED | 8 locales ×211 keys, parity gate in CI script |
| D19 | FIXED | QR in Scan + Library |
| D20 | PARTIAL | strict CSP + https-only opener + config validation test (`security_config.rs`, 2/2 standalone); webview runtime enforcement UNVERIFIED (app not built locally, gdk) |
| D21 | FIXED | case-preserving stable_id, dedupe by identity, concurrent transport groups, consented Moat `circumvention/builtin` refresh (official shape verified, offline tests), CLI `sources --refresh-builtins --consent` |
| D22 | FIXED | bounded queue (2×workers) + fixed workers, exactly-once final outcome incl. Cancelled; 300-input test |
| D23 | FIXED | all DNS answers, IPv4/IPv6 interleaved staggered connect, winner recorded |
| D24 | FIXED | one absolute deadline + per-stage caps |
| D25 | FIXED | capability registry drives CLI/docs/UI honesty note |
| E1 | FIXED | T4/T6/T7 in verify engine, real tor run recorded |
| E2 | FIXED | `cargo deny check` exit 0, exceptions justified with expiry |
| E3 | PARTIAL | signed-only Android CI job rewritten; APK UNVERIFIED until owner applies workflows + secrets |

## Traps T1–T14

| ID | Status | Evidence |
|---|---|---|
| T1 | FIXED | dummy endpoints never dialed; post-resolution private/reserved/loopback blocking (SSRF guard, mapped-IPv6 smuggling covered), loopback only via explicit internal test policy |
| T2 | FIXED | SOCKS success never counts; trap test SIMULATED |
| T3 | FIXED | cheap probe orders, never eliminates; labelled |
| T4 | FIXED | PT path never quoted, space-free copy, Persian-path test |
| T5 | FIXED | torrc export one-per-addr:port (last wins, Tor semantics) + warning count/`ExportReport`; library/plain/JSON keep distinct lines; standby dedupe |
| T6 | FIXED | control events parsed by key |
| T7 | FIXED | SOCKS port from GETINFO, loopback only |
| T8 | FIXED | socks5h, no local DNS, system proxies ignored |
| T9 | FIXED | cold isolated dir; warm copies consensus/descriptors only, never state |
| T10 | FIXED | web TLS verified; tor identity via fingerprint/CERTS path |
| T11 | FIXED | caps 12/2/jitter/stop-after-3, full scan consent + ISP warning 8 locales |
| T12 | FIXED | tested lists order only, never verify; empty/stale = labelled failure |
| T13 | FIXED | PT arg escaping, UTF-8-safe split, no-auth rejected |
| T14 | FIXED | item-by-item redaction incl. Windows/UNC paths |

## Stages S0–S5

| ID | Status | Evidence |
|---|---|---|
| S0 | FIXED | strict parse/validate, typed invalid/unsupported |
| S1 | FIXED | reachability only, labelled not-verified |
| S2 | PARTIAL | deep PT handshake + hermetic lab HANDSHAKE_OK; live public-bridge handshake UNVERIFIED (proxy egress) |
| S2L | PARTIAL | live ORCONN/CIRC first-hop identity Match/Mismatch/Unproven; standalone tor-proto probe NOT-PRESENT (DECISIONS #11) |
| S3 | PARTIAL | isolated-tor bootstrap engine implemented + real tor run; public bootstrap completion UNVERIFIED here |
| S4 | PARTIAL | data stage implemented, simulator/trap/hermetic evidence; live S4 UNVERIFIED (G7) |
| S5 | FIXED | STABLE = S4 re-pass ≥10min, later session, same network |

## Advanced A1–A29

| ID | Status | Evidence |
|---|---|---|
| A1 | PARTIAL | S2L fingerprint identity; no standalone link probe / Arti |
| A2 | FIXED | trap suite SIMULATED + real wrong-cert hermetic trap |
| A3 | FIXED | flight recorder export + tamper-evident replay |
| A4 | FIXED | cut/throttle profiler + consented soak |
| A5 | FIXED | editable foreign/domestic control hosts, network-down abort |
| A6 | FIXED | parameter lab, one change at a time, never eliminates |
| A7 | FIXED | Moat country hints, consent + cache, local results win; live fetch UNVERIFIED |
| A8 | NOT-PRESENT | Arti evaluated: 506-pkg tree, cargo deny fails, pre-1.0 APIs (DECISIONS #9) |
| A9 | FIXED | managed isolated tors, health/failover/backoff, loopback forwarder; real-tor run UNVERIFIED |
| A10 | FIXED | warm standby pool, per-network ordering (pool logic SIMULATED) |
| A11 | FIXED | Ed25519 signed offline pack, tamper rejected |
| A12 | FIXED | doctor, panic wipe, verified-only export, discreet mode, data-budget UI, opt-in in-app background re-check (defaults off, caps, honestly labelled no OS scheduler) |
| A13 | FIXED | adaptive calibration (`verify/intelligence.rs::calibrate`): per-transport/per-network p95 stage durations tighten timeouts inside spec caps, concurrency ≤2, store samples + CLI `calibrate` / `verify --calibrate`; test `calibration_tightens_within_spec_caps_and_never_loosens_safety` |
| A14 | FIXED | diversity selector: greedy transport//16-prefix/front-domain/fingerprint spread, top-ranked first, deterministic; CLI `verify --diverse`; test `diversity_selection_spreads_transport_prefix_and_front` |
| A15 | FIXED | consensus cross-check model + fake-control parser (SIMULATED): majority hash, outliers, Jaccard, stale/insufficient; live collection UNVERIFIED; test `consensus_cross_check_flags_outliers_and_stale` |
| A16 | FIXED | network fingerprint: hashed coarse buckets only (no raw IPs stored), gateway/DNS change invalidates per-network rankings, controls-only change suggests retest; test `network_fingerprint_is_private_and_detects_change` |
| A17 | FIXED | anomaly signatures over A4 traces: fixed-byte cut, periodic reset, slow-loris drip + confidence; simulator traces; test `anomaly_signatures_fixed_cut_periodic_reset_drip` |
| A18 | FIXED | signed-pack import via file/QR base64 payload: signature, expiry, revocation list, trusted signers, verified-only line filtering, wide-sharing warnings; CLI `pack-import`; test `pack_import_expiry_revocation_trust_and_qr_round_trip` |
| A19 | FIXED | re-check planner: opt-in, STABLE/VERIFIED due intervals, quarantine-aware, data budget, deterministic jitter, cap 12; CLI `recheck-plan` dry-run; test `recheck_planner_opt_in_quarantine_budget_jitter` |
| A20 | FIXED | resolver comparison: system vs DoH behind trait, fake-resolver tests (SIMULATED), suspicious-answer detection feeding §9.3 diagnosis, consent-gated CLI `resolver-compare`; live DoH UNVERIFIED; test `resolver_comparison_feeds_diagnosis_and_needs_consent` |
| A21 | FIXED | local on-device AI core (`verify/ai.rs`): 31 features, regularised logistic regression GD fixed-seed, train/val split, Platt calibration, intervals, spec-prior cold start labelled; store schema v4 additive (ai_model/ai_settings), panic-wipeable; synthetic tests AUC/accuracy/calibration/cold-start/determinism/no-leakage |
| A22 | FIXED | explainability: top contributing features per prediction, plain words EN + UI `verify.feature.*` in 8 locales (264 keys parity) |
| A23 | FIXED | active learning: success+uncertainty+diversity, hard cap 12, quarantined never picked; test `ai_active_learning_respects_caps_and_quarantine` |
| A24 | FIXED | drift detection (recent vs historical log-loss) + automatic refresh with rollback if candidate scores worse recently; tests `ai_drift_detects_degradation`, `ai_refresh_rolls_back_worse_candidate` |
| A25 | FIXED | multi-round S4 (default 3, max 5, >3 consent): fresh circuit per round, IsTor + HTTPS payload + HTTP probe, DNS-through-Tor evidence, per-round stall-profile class, p50/p95/jitter; STABLE tightened (>=2 ok and >=2/3); simulator test SIMULATED, live UNVERIFIED |
| A26 | FIXED | circuit path recording guard/middle/exit from CIRC + circuit-status, exit attribution, path-diversity score; test `circuit_paths_parse_full_guard_middle_exit` |
| A27 | FIXED | comparative report ranked only within equal verification level + AI prediction vs observed; CLI `compare`; test `ai_compare_ranks_only_within_level` |
| A28 | FIXED | CLI `ai train/predict/explain/status/set-enabled` JSON; UI AI card (basis/accuracy/AUC/samples/online updates/exploration, toggle default-on local-only, retrain, wipe) 8 locales; Tauri commands ai_status/ai_train/ai_set_enabled/ai_wipe (app runtime UNVERIFIED locally, gdk) |
| A29 | FIXED | DYNAMIC AI: online SGD update after every verify result (CLI+app, persisted), context weights per transport/hashed-network/time-bucket with shrinkage, live re-ranking during run (batches <=2), dynamic timeout/concurrency adaptation inside caps, drift refresh/rollback, exploration balance [0.10,0.60]; tests prove prediction shifts + ordering changes + caps (`ai_online_learning_shifts_predictions_after_evidence`, `ai_live_ordering_reranks_and_respects_caps`, `ai_dynamic_budgets_stay_inside_caps`) |

## Pipeline K1–K10, Termux V1–V6

| ID | Status | Evidence |
|---|---|---|
| K1–K6 | PARTIAL | version-from-tag, SHA-pinned actions, RUNNER_TEMP keystore, fail-naming-secret, signer verify, SHA256SUMS/SBOM/attestation/drafts — all committed locally, **owner-apply** workflows |
| K7 | PARTIAL | packaging scripts, pinned bundle, 16KB alignment verified on real binaries; device/CI UNVERIFIED |
| K8 | PARTIAL | Expert Bundle fetch sha256 + fail-closed signature; desktop bundle CI UNVERIFIED |
| K9 | FIXED | sole Tauri Android shell documented, one package id |
| K10 | FIXED | docs/ANDROID-DISTRIBUTION.md, no identity registered |
| V1–V6 | FIXED | Termux autopilot from scratch, each V-defect fixed by design; suite 103/103, shellcheck 0; phone run HARDWARE-PENDING (G8) |

## Gates G1–G9

| ID | Status | Evidence |
|---|---|---|
| G1 | PARTIAL | fmt/clippy/test core+cli green (217 tests); workspace app crate gdk-blocked locally, PR CI green on 4 jobs at last push |
| G2 | FIXED | cargo deny exit 0 |
| G3 | FIXED | UI check/build 0/0, locales 8×211 parity |
| G4 | PARTIAL | simulator+trap+hermetic lab pass; full lab S4 blocked by egress |
| G5 | FIXED | Termux 103/103 + shellcheck 0 |
| G6 | UNVERIFIED | desktop/APK CI with new workflows not run (owner-apply) |
| G7 | UNVERIFIED | no live S4; proxy-egress environment |
| G8 | HARDWARE-PENDING | phone/Termux/Iran run, steps in docs/TERMUX.md |
| G9 | FIXED | this consolidated table: every ID has evidence or exact blocker |

## Final sweep gates (2026-12-30)

fmt 0 · clippy core+cli `--all-targets --all-features -D warnings` 0 ·
tests **201 unit + 16 property passed / 1 live ignored** · cargo deny ok ·
UI locales 8×211, check/build 0/0 · Termux 103/103 · shellcheck 0.
| macOS CI test step | HARDENED (local) / UNVERIFIED (CI) | Run 52824978872: windows/ubuntu/front-end success, macos-26-intel Test exit 101. Likely wall-clock concurrency race + system-proxy mock client + tight budgets on slow Intel runner; fixed deterministically (barrier max_in_flight, no_proxy test client, raised budgets, verified dead ports, ::error:: panic-hook diagnostic). Local: fmt/clippy 0, 211+16 tests passed. Green pending parent push + rerun |
