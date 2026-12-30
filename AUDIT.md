# BridgeHop audit — Phase 0 (2026-12-30, main @ c929ff4)

Severity: P0 safety/data/false verdict · P1 broken core · P2 reliability/
compatibility/speed · P3 UX/docs. Status after this branch is in
`docs/TRACEABILITY.md`; this file records what was found.

## End-to-end trace of one bridge (as found)

Input (CLI file/stdin/source, UI paste) → `parse_bridge_lines` →
`parse_bridge_line` (normalize, transport, endpoint, params, fingerprint,
front host, stable_id) → scan: fronted/placeholder lines probe front host
:443 (TCP+best-effort TLS), others direct TCP; optional deep obfs4 PT
handshake → `ScanResult{reachability, deep}` → store `record_run` →
reliability query → CLI/UI counts and plain/torrc export filter → export
formats plain/torrc/JSON/QR/SlipNet.

Places information was lost, changed or overstated (all confirmed in code):

1. Parser substring-matched endpoints: `1234.5.6.7:80` → `234.5.6.7:80`,
   `1.2.3.4:443999` → port `44399`, `999.1.1.1` accepted (D7/D14, P0).
2. Unknown transport silently became vanilla and was TCP-probed as such (P0).
3. `stable_id` lowercased the whole line: base64 `cert=` case collisions (P0).
4. Persian digits / bidi marks / Telegram backticks corrupted lines (D15, P1).
5. Front probe: TLS failure still reported `Fronted` = working (D4, P0);
   explicit front ports dropped, always 443 (D6, P1); `url=` beat `front=`
   with no SNI/connect-host separation (D5, P1, still open).
6. `is_working()` ignored `deep`: deep-failed bridges exported/counted/stored
   as working in core, CLI, UI and SQL (D3, P0).
7. Store skipped every non-working result: reliability was always 100% (D1, P0).
8. Cancelled in-flight probes became `Unreachable` (D13, P0); queued probes
   vanished with no outcome (D22, P2). Old scan could clear new scan's cancel
   token, killing Stop (D9, P1).
9. Source cache: any non-empty HTTP 200 cached; fastest mirror won regardless
   of freshness; a built-ins-only aggregate could overwrite a good cache;
   non-atomic writes; no expiry/age (D2/D10/D16, P1/P2).
10. Deep verify: 3 s scan timeout reused, shared predictable state dir,
    stderr discarded, `split_at(255)` UTF-8 panic, no PT-arg escaping,
    no-auth accepted dropping args, missing cert sent as empty (D8/T13, P0/P1).
11. Storage: no migrations/user_version, FKs unenforced, no WAL/busy_timeout
    (D11, P2). Store/CLI errors swallowed (`let _ =`) (P2, still open).
12. CI/release: app crate excluded from clippy/test, hard-coded release tag,
    unpinned actions, top-level `contents: write`, unchecked WebView2 download,
    debug-APK fallback published to draft, Python signing patch, keystore
    password written into workspace `keystore.properties`, no signer
    verification/SHA256SUMS/SBOM/attestation (D12/K, P1, mostly still open).
13. CSP `null`; `open_external` accepted any scheme (D20, P1).
14. 6 of 8 locales missing 26 keys each incl. Persian; no parity gate (D18, P2).
15. QR: backend + IPC exist; overlay CSS exists but no wired Scan/Library
    action found (D19, P3, still open).
16. No redaction anywhere; raw lines incl. `cert=` in DB/JSON/Debug (T14, P1,
    still open). No safety caps/consent for large scans (T11, P0 for Iran
    users, still open). No isolated-Tor S3/S4 engine: nothing in this tree
    proves a bridge carries Tor traffic (mission gap, P0, phases P3+).

## Own findings beyond the register

- F1 (P1) `fetch_all` aggregates transports sequentially (mirrors race in
  parallel, transports do not): D21 partially fixed already, remainder open.
- F2 (P2) CLI cannot cancel a scan (token never cancelled, no Ctrl-C handler).
- F3 (P2) `parse_lines` in sources deduped case-insensitively over the whole
  line — same cert-case collision as D21 (fixed with stable_id dedupe).
- F4 (P2) Reliability ordering by raw rate over-trusted 1/1 samples (fixed:
  Wilson lower bound).
- F5 (P3) README claimed bridges "actually work" and TLS "confirms fronting
  works"; corrected to honest S1/S2 language.
- F6 (P2) One pre-existing `#[ignore]` live-network test; kept and labelled
  live, not counted as coverage (R2/R3).
- F7 (P1) Update check points at upstream `center2055/BridgeHop` releases,
  not this fork — fork users would be offered upstream builds. Recorded;
  changing it is a product decision for the owner (DECISIONS.md).
