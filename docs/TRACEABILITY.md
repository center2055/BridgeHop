# Traceability — requirement → status → code → test → evidence

Branch `feat/bridgehop-spec-p0-p1`. Evidence commands are in `docs/baseline.md`
unless stated. Statuses: FIXED (this branch, tested), PARTIAL, CONFIRMED-OPEN,
NOT-PRESENT (code/feature absent in this tree), BLOCKED, HARDWARE-PENDING.

## Defects D1–D25, E1–E3

| ID | Status | Code | Test / evidence |
|---|---|---|---|
| D1 | FIXED | `store/mod.rs` record every eligible probe; Library `HAVING successes>0`; Wilson ranking | `reliability_counts_failures` (1/4=25%, 2/3=66.67%), `wilson_lower_bound_matches_spec_examples` (1/1≈0.207, 98/100≈0.930) |
| D2 | PARTIAL | `sources/cache.rs` merge-never-shrink; per-transport success tracking still open | `merge_never_shrinks_cached_lines` |
| D3 | FIXED | `model::Verdict` + `ScanResult::verdict/is_working`; CLI summary, UI `isWorking`, store SQL deep_ok | `deep_failure_is_never_working`, `cancelled_and_deep_failed_are_not_successes` |
| D4 | FIXED | `scan/mod.rs` TLS-fail → Unreachable "TLS handshake failed"; README corrected | existing `front_probe_reports_tcp_success_without_tls` + code path; live TLS NOT RUN |
| D5 | FIXED | `model::FrontTarget{connect_host,port,sni,http_host}` + `parse::build_front_targets`: snowflake/meek/conjure fronts = connect+SNI, url host = HTTP Host; meek `targets=` groups; webtunnel `addr=`/`servername=`/`sni-imitation=` split from url host; probe tries every front. Client behaviour checked 2026-12-30 vs snowflake client docs, meek-client docs, lyrebird meek_lite/webtunnel docs | `snowflake_fronts_are_connect_and_sni_url_is_http_host`, `meek_targets_groups_expand_to_every_front`, `webtunnel_addr_and_servername_split_from_url_host`, `fronted_probe_tries_every_front` (legacy url-over-front tests rewritten) |
| D6 | FIXED | `Bridge.front_port` from url/doh/dot/fronts/front; scan probes it, 443 only as default | `dnstt_dot_keeps_port`, `webtunnel_url_port_is_kept` |
| D7 | FIXED (parser) | tokenised strict parser, Unknown preserved, fingerprint/iat-mode/cert-charset/duplicate-param validation, `invalid_reason`; TCP-as-reachable remains S1 labelling, not verification | `unknown_transport_is_preserved_not_vanilla`, `invalid_endpoints_are_rejected_not_truncated`, `invalid_iat_mode_and_duplicate_params_are_flagged` |
| D8 | PARTIAL | unique owner-only state dir, stderr drained bounded, UTF-8-safe split, PT-arg escaping, cert required, no-auth rejected, 30 s deep floor. Still obfs4-only; process-tree kill = kill+wait of direct child | `split_never_panics_on_utf8_boundary`, `obfs4_args_escape_and_require_cert`, `no_auth_selection_is_rejected_when_args_required`; real lyrebird NOT RUN (absent) |
| D9 | PARTIAL | run-id registry in `src-tauri/src/state.rs`; events still carry no run ID, UI mount-restore unchanged | `old_scan_finish_does_not_clear_new_scan_token` (app crate NOT RUN locally: gdk absent) |
| D10 | PARTIAL | 8 MiB cap, only valid bridge lines kept, atomic cache writes. Freshest-valid/redirect policy still open (fastest mirror wins) | code + existing source tests |
| D11 | PARTIAL | WAL, busy_timeout, foreign_keys, user_version=2, additive column migration. Backup/transactional migration framework still open | store tests pass on migrated schema |
| D12 | PARTIAL (owner-apply) | CI app-crate+deny+termux jobs, release K1-K6, nightly, SHA-pinned actions, Python patch -> bash; committed locally d2e8740 but GitHub App lacks workflows permission (403) so workflows NOT pushed/applied; APK UNVERIFIED | YAML validated (js-yaml); greps: no hard-coded tag, no python, all 39 uses SHA-pinned |
| D13 | FIXED | `Reachability::Cancelled`, queued+in-flight, excluded from stats/store | `cancelled_scan_reports_cancelled_not_dead`, store test |
| D14 | FIXED | exact-token endpoint, std::net, u16 port, reject-not-truncate; regex dependency removed | parser tests above; CLI smoke 999.1.1.1 → unparsed |
| D15 | FIXED (core) | Persian/Arabic digits, bidi/ZW/BOM strip, fullwidth :/=, tabs, backticks, meek_azure alias. "Show what changed" UI still open | `persian_and_telegram_pastes_normalize`, `meek_azure_alias_is_recognized` |
| D16 | FIXED | `sources/cache.rs` 7-day `FRESH_TTL_SECS`, `age_secs/is_fresh`; `FetchResult{from_cache,fetched_unix,cache_age_secs,stale}`; merged cache keeps original timestamp; age+stale shown in CLI and UI (8 locales) | `cache_age_and_freshness_are_enforced`; UI check/build 0/0 |
| D17 | PARTIAL | Scan progress events buffered and flushed every 100 ms in UI (was render+sessionStorage write per bridge; now ≤~10 flushes/s at any scan size). Virtualisation and persist-at-end still open | code + UI check/build 0/0; no runtime profile captured (UNVERIFIED perf) |
| D18 | FIXED | 26 keys × 6 locales translated (azb/ckb/de/fa/fr/zh), `ui/scripts/check-locales.mjs`, CI step; T11/D16 keys added to all 8 | `npm --prefix ui run check:locales` → 8×146 parity OK |
| D19 | FIXED | QR button per row in Scan and Library wired to existing `qr_svg` backend, modal + Escape/close | UI check/build 0 errors 0 warnings; existing `qr_svg_produces_svg` core test |
| D20 | PARTIAL | strict CSP in tauri.conf.json; open_external https-only. CSP runtime UNVERIFIED (app not built here) | config diff; build BLOCKED locally |
| D21 | PARTIAL | stable_id case-preserving + source dedupe by identity FIXED; mirrors parallel already; transports still sequential, built-ins static | `stable_id_preserves_cert_case` |
| D22 | PARTIAL | every input gets final outcome incl. Cancelled; still one spawned task per bridge behind semaphore | cancelled test |
| D23 | FIXED | `scan/tcp.rs resolve_all` (all answers, IPv4/IPv6 interleaved, deduped) + `connect_staggered` 250 ms happy-eyeballs, winner recorded in detail | `interleave_alternates_families_and_dedupes`, `staggered_connect_uses_second_address_and_records_winner` |
| D24 | FIXED | one absolute per-probe deadline; DNS capped at half remaining (max 5 s), TCP/TLS/remaining fronts share the rest | `absolute_deadline_bounds_the_whole_probe` |
| D25 | FIXED | `capability.rs` registry transport x S0-S5; CLI `capabilities` table/json/markdown; docs/TRANSPORT-SUPPORT.md generated; UI reachable!=verified note 8 locales | 4 capability tests incl. nothing claims VERIFIED; CLI output in commit 5f7c64d |
| E1 | FIXED (P3) | ClientTransportPlugin space-free path (T4), control events parsed by key (T6), GETINFO socks listener (T7) in `verify/` | `torrc_rejects_injection_and_never_quotes_pt_path`, `pt_path_with_spaces_and_persian_is_copied_space_free`, `bootstrap_parsed_by_key_not_position`, `orconn_and_listeners_and_circuit_parsed`; real tor 0.4.9.18 run (docs/VERIFICATION.md) |
| E2 | FIXED | deny.toml + cargo update + rusqlite 0.41 (CVE-2026-119375); 5 transitive Tauri GTK/zbus advisories ignored with reason+expiry | `cargo deny check` exit 0 locally 2026-12-30: advisories/bans/licenses/sources ok |
| E3 | PARTIAL/UNVERIFIED | Android CI job rewritten (signed only, signer verify, artifacts); not run: workflows owner-apply + no SDK/JDK locally | release.yml YAML + local patch-script bash -n; APK NOT RUN |

## Traps T1–T14

| ID | Status | Note |
|---|---|---|
| T1 | PARTIAL/FIXED | placeholder ranges by parsed IP (doc/benchmark/reserved/link-local), dummy endpoint never dialed, front routing kept. Private-target blocking after resolution still open |
| T2 | FIXED | SOCKS success never counts: S2 needs ORCONN CONNECTED through PT, VERIFIED needs S4 data | `trap_snowflake_socks_success_broker_dead` (SIMULATED) |
| T3 | PARTIAL/FIXED (S1) | cheap-probe failure tries remaining fronts and is labelled "cheap probe only, real client may still work"; never eliminates a candidate at S1. S2 engine still P3 |
| T4/T6/T7 | FIXED | never quote PT path (copy space-free, Persian-path tested); bootstrap/ORCONN parsed by key; SOCKS port from GETINFO net/listeners/socks, loopback only | tests above; live tor run |
| T5 | PARTIAL | exact duplicates deduped; same addr:port distinct lines kept distinct; torrc export collapse handling needs connect mode |
| T8 | FIXED | socks5h hostname-in-SOCKS in `verify/data.rs`, no local DNS, system proxies ignored, unique creds per attempt | fake-SOCKS tests assert ATYP=domain |
| T9/T10 | PARTIAL | cold isolated DataDirectory per test (warm re-check not implemented); web TLS verification on in S4, tor link identity via fingerprint (S2L) | engine code + live run; warm mode open |
| T11 | FIXED | default caps: 12 candidates, 2 concurrent, 250 ms jitter, stop after 3 successes; skipped = Cancelled evidence-free. Full scan only via CLI `--full-scan` / UI consent checkbox with ISP-visibility warning (8 locales) | `safety_cap_skips_beyond_twelve_without_consent`, `safety_cap_stops_after_enough_successes` |
| T12 | PARTIAL | tested lists only order/fetch; nothing marks them verified; empty source errors |
| T13 | FIXED | escaping, UTF-8-safe split, no-auth rejection, cert required (tests above) |
| T14 | FIXED | `redact` module: every front/SNI list item, URL, cert/pubkey, endpoint IP, fingerprint, secret path redacted individually; ScanResult/deep detail redacted at creation; Bridge/ScanResult `Debug` redacted; CLI history redacted. Explicit exports unredacted | `snowflake_fronts_and_url_redacted_item_by_item`, `webtunnel_and_obfs4_secrets_redacted`, `diagnostic_text_redacts_paths_ips_and_urls`, `debug_output_is_redacted` |

## Verification stages / advanced / pipeline / Termux

| Area | Status |
|---|---|
| S0 parse | FIXED (strict, typed invalid/unsupported) |
| S1 reachability | PARTIAL (TCP + front TLS with D5 targets, D23 staggered DNS, D24 deadline, T11 caps, T14 redaction; still not verification) |
| S2 handshake | PARTIAL (obfs4 deep only, real binary NOT RUN here) |
| S2L/S3/S4 | IMPLEMENTED (partial, runtime binaries) | `verify/engine.rs` isolated tor + SAFECOOKIE + TAKEOWNERSHIP; S4 data stage; CLI `verify`/`doctor`. S5 NOT-PRESENT | 103 core tests; REAL-PT run vs tor 0.4.9.18+lyrebird: obfs4 stall(2,conn_done_pt), snowflake stall(10,conn_done) in proxy-egress env; live S4 UNVERIFIED (docs/VERIFICATION.md) |
| A1–A12 | PARTIAL | A2 trap suite + A3 flight record (redacted timeline in VerifyRecord) + A12 doctor done; ranking decay/Thompson/quarantine pure functions done; A1 link probe = S2L fingerprint check (no Arti); A4-A11 open | simulator/ranking tests |
| K1-K6,K9,K10 | PARTIAL (owner-apply) | K1 version tag/input+versionCode, K2 least-priv+SHA pins+WebView2 checksum gate, K3 RUNNER_TEMP 600+always delete, K4 fail naming secret/no debug APK, K5 signer vs var, K6 SHA256SUMS/SBOM/attestation/drafts, K9 sole Tauri Android org.bridgehop.app, K10 docs/ANDROID-DISTRIBUTION.md. K7/K8 tor packaging NOT-PRESENT | YAML/grep evidence; CI execution UNVERIFIED |
| V1-V6 / S11 | FIXED (simulated) / HARDWARE-PENDING | scripts/termux/bridgehop-termux.sh from scratch, V1 both-agree V2 hard refusal V3 run binding V4 asset binding V5 fake gh real jq V6 one-signer+authenticated backup; docs/TERMUX.md | bash test suite 103 passed 0 failed locally; shellcheck NOT RUN (absent, CI job added); phone NOT RUN |
| G1 | PARTIAL: fmt + core/cli clippy/test green; workspace incl. app BLOCKED locally (gdk) |
| G2 | FIXED locally: cargo deny check exit 0 (exceptions justified in deny.toml) |
| G3 | FIXED locally: UI check/build 0/0 + locale parity |
| G4 | PARTIAL | censor simulator + trap suite + fake PT/control PASS (SIMULATED); hermetic real lyrebird+bridge lab NOT RUN | `verify::simulator` tests |
| G5 | PARTIAL: Termux suite 103/103 local; shellcheck NOT RUN locally (CI job owner-apply) |
| G6 | UNVERIFIED: desktop/APK CI not run with new workflows (owner-apply) |
| G7 | UNVERIFIED | live S4 attempted with real tor/lyrebird; environment egress is HTTP-proxy-only, bridges cannot complete (evidence docs/VERIFICATION.md) | flight records summarized there |
| G9 | This file; every row has evidence or a stated blocker |
| G8 | HARDWARE-PENDING | phone/Termux/Iran run not done; exact steps in docs/TERMUX.md |

## P4/P5 sweep (2026-12-30, supersedes rows above where they conflict)

| ID | Status | Evidence |
|---|---|---|
| D9 | PARTIAL | run-id registry reused by scan **and** verify; verify-progress events carry the record (run_id inside). UI mount-restore still open; app crate NOT RUN locally (gdk-3.0 absent) |
| D11 | PARTIAL→FIXED (feasible) | schema v3 additive + pre-migration file backup (`bridgehop.db.bak-v2`) + migration test preserving user data; WAL/FK/busy_timeout. General transactional framework still open |
| D17 | PARTIAL | batched progress (100 ms); virtualisation + runtime profile still open (UNVERIFIED perf) |
| T9 | FIXED | warm re-check copies allowlisted cached consensus/descriptors only, never state; cold/warm labelled, timings never compared. Test `warm_cache_copies_only_directory_data` |
| S5 | FIXED | STABLE only after S4 re-pass ≥10 min later, later session, same network; store-backed in CLI+app. Test `stable_requires_ten_minutes_and_later_session` |
| Ranking §9.1 | FIXED | decay/Thompson ordering + quarantine (3 failures → 30m/2h/8h/24h/72h, release only by S4) enforced in candidate selection per network. Store test covers quarantine/selection/verified-lines |
| A3 | FIXED | flight export `bridgehop-flight/1` (redacted, no raw line) + `flight-replay` recomputes verdict, rejects tampering; lab flight replayed consistent |
| A5 | FIXED | editable foreign/domestic control hosts; doctor/verify preflight; local-network-down aborts, marks nothing dead |
| A9 | PARTIAL | loopback-only SOCKS forwarder + health-checked failover implemented and tested (`connect` CLI); launching/managing upstream tors + warm standby automation NOT done — exact gap |
| A11 | FIXED | Ed25519 signed pack from VERIFIED/STABLE store lines, warning inside pack, tamper/relabel rejected; `pack-create`/`pack-verify` CLI; cargo deny still ok |
| A12 | PARTIAL | doctor (tor/pt/data-dir/store/cache/transports + controls), panic wipe (store VACUUM + source cache, `--yes` required), verified-only export. Discreet mode/background re-check/data-budget UI open |
| A1/A2 | PARTIAL/FIXED | A1 = S2L fingerprint check (no Arti second opinion); A2 trap suite SIMULATED + real wrong-cert trap in hermetic lab |
| A4/A6/A7/A8/A10 | PARTIAL/OPEN | A10 per-network memory done (store); A4 profiler, A6 parameter lab, A7 country hints, A8 Arti: NOT-PRESENT, deferred with reason (no live network/consent surface here) |
| UI §13 | FIXED (build) / UNVERIFIED (runtime) | Verify page S0–S5 timeline, plain-words failure + next step, safety consent, doctor panel, verified-only copy, 8 locales ×190 keys parity, RTL. UI check/build 0/0; Tauri app build BLOCKED locally (gdk) |
| G1 | PARTIAL | fmt 0; clippy core+cli -D warnings 0; tests 111 passed/1 live ignored; workspace incl. app BLOCKED (gdk) |
| G2 | FIXED | cargo deny check exit 0 (ed25519-dalek added, licenses ok) |
| G3 | FIXED | UI check/build 0 errors 0 warnings; locales 8×190 parity |
| G4 | PARTIAL | simulator+trap SIMULATED pass; hermetic real lab: correct cert HANDSHAKE_OK (S2, ORCONN CONNECTED, consensus loading 30% then stall — bridge cannot fetch consensus via proxy egress), wrong cert FAILED stall(2). Full lab S4 BLOCKED by environment directory access |
| G5 | PARTIAL | Termux suite 103/103 + bash -n; shellcheck NOT RUN locally (CI job owner-apply) |
| G6 | UNVERIFIED | desktop/APK CI with new workflows not run (owner-apply) |
| G7 | UNVERIFIED | no live S4 recorded; proxy-egress environment |
| G8 | HARDWARE-PENDING | phone/Termux/Iran steps in docs/TERMUX.md + PR body |
| G9 | FIXED | this file: every ID has evidence or a stated blocker |
| §17 audit | FIXED/JUSTIFIED | no todo!/unimplemented!/dead controls; deadline-panic guard added; store errors now visible; remaining unwrap/allow justified in docs/TEST-RESULTS.md audit note |
| Windows CI clippy | FIXED (local) / UNVERIFIED (CI) | Run 52792077173 failed at Clippy (not Test): `unused-mut`/`unused variable buf` in `verify/control.rs` `random_32` — `buf` only used under `cfg(unix)`. Declaration moved into the cfg block, no `allow()`. Same pattern in CLI pack-key seed (unused-mut + unreachable write on Windows) restructured into cfg-gated `create_pack_seed`. Full cfg audit crates/+src-tauri: other sites platform-safe. Evidence: fmt 0, clippy core+cli `-D warnings` 0, tests 111/1 ignored, deny 0, UI 0/0, Termux 103/103; cfg shapes compiled `rustc --target x86_64-pc-windows-gnu -D warnings` OK (full cross-clippy BLOCKED: no mingw headers for ring/rusqlite). Green Windows CI pending parent push + rerun |
| Windows CI test step | HARDENED (local) / UNVERIFIED (CI) | Run 52793896345 windows job failed after clippy fix (ubuntu/macOS/front-end green), Test step first run on Windows. Audit of 112 core/cli tests: no certain Windows failure; fixed possible ones — 2s loopback budgets to 5s, simulator data_stall 300ms to 1s, dead-port refusal verified with bounded retry (ephemeral reuse), front-pair 10s, deadline warm-up, SOCKS mock EOF clean, unique pid+nanos temp dirs, backup errors propagated, forwarder connect-retry, spaced-workdir PT refusal (T4), cmd.exe fake-PT equivalent. Assertions unchanged. Evidence: fmt 0, clippy -D warnings 0, tests 111/1 ignored, deny ok, UI 8x190 0/0, Termux 103/103. Green pending parent push + rerun |
| Windows CI root cause | FIXED (local, reproduced) / UNVERIFIED (CI) | Cross-clippy x86_64-pc-windows-gnu (zig 0.17.1 sha256-verified + cargo-zigbuild): `large_enum_variant` Command::Verify, VerifyArgs 328B on Windows. Boxed variant; windows clippy --all-targets -D warnings exit 0. Wine 12.0-rc2 full suite: 111 passed/0 failed/1 ignored after Content-Length fix in fetch_via_tor (throttling DataStall). Commit 333efdb. CI green pending parent push + rerun |

## Remaining-open sweep (2026-12-30, after PR #1 CI all-green)

| ID | Status | Evidence |
|---|---|---|
| A4 | FIXED (classifier+CLI) | `verify/lab.rs` `classify_transfer`: Healthy/Slow/StalledAtByte/Reset/DelayedCut/Cancelled/Inconclusive from S4 byte curve (`data::fetch_via_tor_traced` samples, profile in VerifyRecord + flight log). Consented larger payload (cap 8 MiB) + soak (cap 300 s) via `verify --payload-kb/--soak-secs/--profile-consent`, validated by `ProfileOptions`. Tests: `profiler_classifies_simulator_traces`, `profiler_options_caps_and_consent`. Live soak UNVERIFIED (proxy egress) |
| A6 | FIXED | `param_variants`: baseline + one-parameter variants (front rotation from fronts=, explicit front/url/servername/utls-imitate), cap 12, `eliminated_on_cheap_probe=false` always (T3). CLI `param-lab` dry-run default, `--run --consent` verifies each. Test `param_lab_one_change_at_a_time_and_never_eliminates` |
| A7 | FIXED (offline-tested) | Moat `circumvention/settings` client behind `HintTransport` trait; endpoint/shapes verified vs Tor Browser Moat module + rdsys types (DECISIONS #10); consent-gated fetch, 7-day cache, `order_transports` local-VERIFIED-first. CLI `country-hints`. Tests: parse/order/local-wins, consent refusal, cache TTL — no live call in tests; live fetch UNVERIFIED here |
| D17 | FIXED (build) | Scan list virtualised: fixed 42px rows, 480px viewport, overscan 8, spacer rows, sticky header; only visible window rendered at any scan size. UI check/build 0/0, locales 8×190. Runtime profile still UNVERIFIED |
| D9 | FIXED (build) | Backend `ScanSnapshot{run_id,running,results}` streamed as results arrive; `scan-started`/`scan-progress`/`scan-done` carry run_id; UI drops stale-run events and reconciles on mount via `scan_state` (Stop state + results restored). Test `snapshot_reconciles_mount_restore_and_drops_stale_results` (app crate NOT RUN locally: gdk absent) |
| A9 | FIXED (lifecycle) | `verify/connect.rs` `ManagedTor`: isolated tor per bridge, SAFECOOKIE, TAKEOWNERSHIP, GETINFO socks, health (process+SOCKS+bootstrap%), graceful shutdown, RAII cleanup; `restart_backoff` 1s→60s cap + `UpstreamState`. CLI `connect --bridges` supervisor (max 4 tors, 15s health cycle, forwarder snapshot refresh on membership change); `--socks` external mode kept. Tests: backoff, failover, missing-tor, fake-tor timeout kill/cleanup (unix). Real-tor managed run UNVERIFIED (no bundle in env) |
| A8 | NOT-PRESENT (evaluated) | DECISIONS #9: arti-client 0.49.0 docs checked; scratch tree 506 packages, `cargo deny` FAILS (advisories+licenses) with repo deny.toml; APIs pre-1.0/outside semver for bridge/pt. Revisit at 1.x or deny-green |
| Gates | VERIFIED local | fmt 0; clippy core+cli -D warnings 0; tests 121 passed/1 live ignored; cargo deny ok; UI locales 8×190, check/build 0/0; Termux 103/103. Windows-gnu clippy NOT RUN this milestone (zig absent in env; cargo-zigbuild present) — CI on PR #1 is the Windows proof after parent push |

## Spec remainder sweep (2026-12-30, §9.2/§9.3/§14/§15, A1/A10, K7/K8)

| ID | Status | Evidence |
|---|---|---|
| §9.3 diagnosis | FIXED (hypothesis-only) | `diagnose.rs` pure classifier: DNS poisoning vs DoH, SNI filtering, TLS reset after ClientHello, address block, volume cut at same byte, UDP/STUN filtering, shutdown/allow-list + LocalNetworkDown/NoBlocking/Inconclusive; evidence + counter-evidence, confidence wording never certainty, label always HYPOTHESIS_ONLY; discriminators enforced (no DoH comparison ≠ poisoning, etc.). CLI `diagnose --consent [--evidence] [--check-controls]`, exit 1 without consent. 21 tests |
| §9.2 sources | FIXED (routes) / labelled failures | `fetch_parallel`: direct/system-proxy/user-proxy/CDN-mirror routes concurrently under one deadline (25s default), per-source SourceStatus (Success/Empty/Failed/TimedOut/Unsupported/Stale), dead source never fails run, all-empty = ok:false labelled FAILED, stale cache labelled with age; verified-bridge route = labelled Unsupported stub (nothing fetched); SOCKS user-proxy Unsupported (reqwest built without socks). 8 mock-server tests. Live URL check 2026-12-30 in docs/SOURCES-CHECK.md: raw/Pages/jsDelivr 200 (jsDelivr stale), Statically unreliable/timeouts, obfs4_ipv6_tested 200 but 0 bytes everywhere, meek.azureedge.net empty reply — all labelled, none invented/substituted |
| §15 property/fuzz | FIXED | `tests/property.rs` 16 deterministic seeded tests (xorshift64*, zero new deps): parser 15k arbitrary strings + 6k lossy-UTF8 + 8k mutation, normaliser/importer, JSON import, control replies; PT IPC + SOCKS parsers extracted pure with cfg(test) property modules (deep-verify feature). 3 real bugs found+fixed with regressions: unhex non-ASCII panic, normaliser non-idempotent (Bridge Bridge / Bridge #…), split_socks_args >255B password field |
| §14 performance | MEASURED (in-memory) | `examples/bench.rs`, numbers in docs/TEST-RESULTS.md: 10k entries parse+dedupe 69.5ms, rank 23.1ms, store insert 136ms, reliability query 30.5ms, simulator 0.06ms; linear growth. Hotspot fixed: select_candidates prepare-once, rank 238ms→23ms at 10k. On-disk WAL timing UNVERIFIED |
| A10 standby | FIXED (core+CLI) / SIMULATED pool | `verify/standby.rs`: only VERIFIED/STABLE admitted, per-network ordering (same-label > unlabelled > other; STABLE first; recent; Iran tie-break), T5 dedupe, pool target warm 2 (clamp 1..4), promotion on active death, backoff refill. CLI `connect --standby [--network-label] [--warm]` opt-in + provider-visibility warning + store candidates + 15s maintain/forwarder refresh. 7 fake tests. Quarantined-id exclusion not applied (verified lines carry no quarantine state); real-tor standby UNVERIFIED |
| A1 link probe | PARTIAL (gap closed) | S2L now captures ORCONN-CONNECTED + CIRC BUILT first hops live, records S2L on bootstrap-stall path, `link_identity` Match/Mismatch/Unproven (no fingerprint ⇒ unproven, never pass). tor-proto 0.49 evaluated in DECISIONS #11: low-level, no timeouts, same deny/size family as A8 — standalone pre-bootstrap probe NOT-PRESENT |
| K7/K8 packaging | SCRIPTS / UNVERIFIED | `scripts/packaging/`: fetch-tor-bundle.sh pinned Expert Bundle 16.0.4, 8 target sha256s from signed sums, OpenPGP signature fail-closed (pinned fingerprint; --skip-signature = labelled UNVERIFIED downgrade), safe extraction, never executes downloads; check-alignment.sh 16KB PT_LOAD check; jniLibs arm64-v8a/armeabi-v7a layout README. Evidence: android tarballs hash-matched, all 6 binaries p_align=0x4000, alignment script passes them/fails /bin/true; signature path fails closed here (key fetch blocked) — UNVERIFIED until CI/device |
| G5 shellcheck | FIXED | ShellCheck 0.12.0 (sha256 matched release digest): 23 findings in Termux scripts fixed (SC2337/SC2155/SC2015/SC2012); `shellcheck scripts/termux/*.sh scripts/packaging/*.sh` exit 0, bash -n clean, Termux suite 103/103 |
| Owner-apply | BUNDLE READY | docs/OWNER-APPLY.md + docs/owner-apply-workflows.patch (964 lines vs main c929ff4); verified on fresh main worktree: git apply --check OK, applied files byte-identical to branch. Workflows themselves still owner-apply (App lacks workflows permission) |
| Gates | VERIFIED local | fmt 0; clippy core+cli --all-targets --all-features -D warnings 0; tests 165 unit + 16 property passed / 1 live ignored; cargo deny ok; UI locales 8×190, check/build 0/0; Termux 103/103; shellcheck 0. Live S4 UNVERIFIED, phone/Iran HARDWARE-PENDING |
