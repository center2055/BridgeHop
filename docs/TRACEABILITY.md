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
| D12 | CONFIRMED-OPEN | CI excludes app crate; release hard-coded tag, unpinned actions, contents:write, debug-APK fallback, Python patch, unchecked download. Only locale-parity CI step added here | audit of ci.yml/release.yml; P2 phase |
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
| D25 | CONFIRMED-OPEN | no capability matrix; deep desktop-only handled ad hoc | audit |
| E1 | NOT-PRESENT | no ClientTransportPlugin/control-port code in this tree to lock; T5 exact-duplicate dedupe added | `duplicate_lines_are_deduped` |
| E2 | BLOCKED | cargo-deny not installed; deny check NOT RUN | baseline.md |
| E3 | BLOCKED | Android APK not built here (no SDK/JDK); CI release workflow exists but unverified | baseline.md |

## Traps T1–T14

| ID | Status | Note |
|---|---|---|
| T1 | PARTIAL/FIXED | placeholder ranges by parsed IP (doc/benchmark/reserved/link-local), dummy endpoint never dialed, front routing kept. Private-target blocking after resolution still open |
| T2 | CONFIRMED-OPEN | no Snowflake/meek handshake engine yet; S1 never labelled verified |
| T3 | PARTIAL/FIXED (S1) | cheap-probe failure tries remaining fronts and is labelled "cheap probe only, real client may still work"; never eliminates a candidate at S1. S2 engine still P3 |
| T4/T6/T7 | NOT-PRESENT | no torrc/control-port code yet (P3) |
| T5 | PARTIAL | exact duplicates deduped; same addr:port distinct lines kept distinct; torrc export collapse handling needs connect mode |
| T8 | CONFIRMED-OPEN | no S4 data client yet |
| T9/T10 | NOT-PRESENT | no isolated tor yet |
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
| S2L/S3/S4/S5 | NOT-PRESENT — no isolated Tor engine; nothing may claim VERIFIED |
| A1–A12 | NOT-PRESENT except Wilson ranking part of §9.1 (Thompson/quarantine open) |
| K1–K10 | CONFIRMED-OPEN (see D12); K9: Tauri Android is the only Android path in tree |
| V1–V6 / §11 | NOT-PRESENT — no Termux script in this tree; write from scratch in P2, phone HARDWARE-PENDING |
| G1 | PARTIAL: fmt + core/cli clippy/test green; workspace incl. app BLOCKED locally (gdk) |
| G2 | BLOCKED (cargo-deny absent) |
| G3 | FIXED locally: UI check/build 0/0 + locale parity |
| G4–G8 | NOT RUN / HARDWARE-PENDING (no simulator, lab, Termux suite, APK, live S4, phone) |
| G9 | This file; every row has evidence or a stated blocker |
