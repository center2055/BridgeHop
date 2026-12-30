# Security

How BridgeHop protects its users, what it deliberately does not do, and
where the gaps are. Threat analysis is in `docs/THREAT-MODEL.md`; this
file is the control inventory. Labels are honest: a control described
here is implemented in the tree unless marked PARTIAL / UNVERIFIED /
BLOCKED / NOT RUN / HARDWARE-PENDING (evidence: `docs/TRACEABILITY.md`).

## User safety first (SPEC §0, §10)

Collision order: user safety → measurement honesty → existing
behaviour/data → features → speed.

- **Safety caps by default (T11).** A scan or verify run tests at most
  12 candidates, 2 concurrently, with 250 ms jitter, and stops after
  3 successes (scan) / 3 VERIFIED (verify). Skipped candidates are
  `Cancelled` and evidence-free. The full archive is never auto-tested;
  exceeding the caps needs explicit consent (CLI `--full-scan`; UI
  checkbox with an ISP-visibility warning in all 8 locales). The Termux
  bridge test defaults to 12 candidates, 1 at a time, stop after
  3 VERIFIED, with the worst-case data budget shown up front.
- **Honest verdicts.** S1 REACHABLE is never presented as verification;
  VERIFIED requires a passed S4 data stage and is unrepresentable without
  one in the evidence model. A cheap-probe failure never eliminates a
  candidate (T3); SOCKS success never counts as a handshake (T2).
- **No telemetry.** BridgeHop sends nothing about the user or their
  bridges anywhere. The only outbound traffic is what the user asked for:
  bridge probes, source-list fetches, and the update check (see below).
  Private bridges are never shared without an explicit export action.
- **Redaction by default (T14).** Diagnostic detail, `Debug` output, CLI
  history, flight records, and the Termux `report.json` redact fronts/
  SNIs, URLs, certs/pubkeys, endpoint IPs, fingerprints, and secret paths
  item-by-item. Explicit exports (plain/torrc/JSON/QR) are unredacted —
  that is their purpose — so treat an exported file as sensitive.
- **Update check caveat (F7, PARTIAL).** The update check currently
  points at upstream `center2055/BridgeHop` releases, not this fork, so
  fork users could be offered upstream builds. Retargeting is an owner
  decision (`docs/DECISIONS.md` #7); until then, verify any downloaded
  build against `SHA256SUMS` and the signer fingerprint.

## Hostile input handling

Bridge lines, source lists, and pasted text are treated as hostile:

- Strict tokenised parser: exact-token endpoints (no substring matching),
  reject-not-truncate, `u16` ports, fingerprint/`iat-mode`/cert-charset/
  duplicate-parameter validation, unknown transports preserved and never
  probed as vanilla (D7/D14). Normalisation (Persian/Arabic digits,
  bidi/zero-width/BOM stripping, fullwidth punctuation, Telegram
  artefacts) never silently turns one bridge into a different bridge;
  invalid lines are `INVALID_CONFIG`/`invalid_reason`, not repaired.
- torrc injection is rejected: control characters in a bridge line fail
  validation before any torrc is written; exactly one `Bridge` line per
  isolated tor.
- PT arguments are escaped; a no-auth SOCKS selection is rejected when
  args are required (so `cert=` cannot be silently dropped); a missing
  cert is an error, never sent empty (D8/T13). The PT executable path is
  never quoted in `ClientTransportPlugin` — it is copied to a space-free
  path instead (T4).
- Source fetches: 8 MiB cap, only valid bridge lines are kept, cache
  writes are atomic, the cache never shrinks, and a 7-day freshness TTL
  with visible age/stale labelling applies (D2/D10/D16). Freshest-valid/
  redirect policy is still PARTIAL (fastest mirror wins).
- Placeholder/documentation/reserved endpoints are classified by parsed
  IP and never dialed; front routing is kept (T1 PARTIAL — private-target
  blocking after DNS resolution is still open; loopback stays testable
  for hermetic labs by decision, `docs/DECISIONS.md` #5). There is no
  range scanning.

## Process and network isolation (verify engine)

- One fresh tor per bridge: unique owner-only DataDirectory, deleted on
  every exit; `SocksPort`/`ControlPort` bound to `127.0.0.1:auto` only;
  cookie authentication + SAFECOOKIE with the server hash verified before
  the client hash is sent; `__OwningControllerProcess` + `TAKEOWNERSHIP`
  so tor dies with the controller; `SafeLogging`, `AvoidDiskWrites`.
- S4 data stage: unique SOCKS credentials per attempt (circuit
  isolation), hostname inside SOCKS (socks5h — no local DNS leak, system
  proxies ignored), web TLS verification on, circuit first hop checked
  against the bridge fingerprint (S2L) before data flows.
- Deep verify (S2 obfs4): unique owner-only state dir, bounded stderr
  drain, UTF-8-safe output splitting, 30 s floor. PARTIAL: obfs4-only,
  and process-tree kill is kill+wait of the direct child.
- Measurement validity: VPN/proxy results must be tagged not
  representative (CLI `--vpn` flag exists; automatic detection is
  PARTIAL). Network labels stay on device. CI/datacentre results say
  nothing about Iran.

## App shell

- Strict CSP in `src-tauri/tauri.conf.json` (`default-src 'self'`,
  `object-src 'none'`, `frame-ancestors 'none'`, connect-src limited to
  self/IPC and `https://api.github.com`). CSP runtime behaviour is
  UNVERIFIED — the app crate does not build in the dev container
  (gdk-3.0 absent, BLOCKED).
- `open_external` hands only `https://` URLs to the OS handler; `file:`,
  custom schemes, and bare hosts are refused (D20).
- Scan cancellation uses a run-id registry so a finishing old scan
  cannot clear a new scan's token (D9 PARTIAL: progress events still
  carry no run ID).

## Supply chain

- `cargo deny check` passes locally (E2/G2): advisories/bans/licenses/
  sources OK, with 5 transitive Tauri GTK/zbus advisories ignored with
  reason + expiry in `deny.toml`. rusqlite was updated to 0.41 for
  CVE-2026-119375. Dependencies are locked (`Cargo.lock`); reqwest uses
  rustls with bundled webpki roots + native roots (no OpenSSL).
- Release workflows (K1–K6/K9/K10) are rewritten: SHA-pinned actions,
  least-privilege permissions, keystore only in `$RUNNER_TEMP`
  (owner-only, deleted `always()`), Android job fails naming the missing
  secret and never publishes a debug APK, signer verified against
  `ANDROID_CERT_SHA256` in CI, `SHA256SUMS` + SBOM + provenance
  attestation, draft releases. **BLOCKED / OWNER-APPLY:** the GitHub App
  lacks the `workflows` permission (403), so these files are not pushed
  and their execution is UNVERIFIED. Until the owner applies them, do not
  assume a release was produced by this pipeline.
- Signing secrets must be unreachable from PR/fork workflows: repository
  secrets referenced only by the release workflow, never by
  `pull_request` workflows, with approval required for fork PR runs
  (requirement stated in `docs/TERMUX.md`; enforcement lives in the
  workflow files).
- Tor Expert Bundle used for the P3 real-PT run: tarball sha256 verified
  against `sha256sums-signed-build.txt`; the sums file's own signature
  was NOT verified. K7/K8 (bundling tor/lyrebird into Android/desktop
  builds from a pinned, signature-verified bundle) is NOT-PRESENT —
  `verify` currently needs runtime binaries.
- Android: sole Tauri shipping path, package `org.bridgehop.app`,
  exactly one signer matching `ANDROID_CERT_SHA256`, not debuggable,
  both ABIs, 16 KB alignment check (designed in CI; APK build UNVERIFIED
  until workflows are applied and run). See
  `docs/ANDROID-DISTRIBUTION.md`.

## Termux signing-key handling (HARDWARE-PENDING)

Designed and SIMULATED-tested (103/103 hermetic suite), not yet run on a
phone: exactly three signing secrets uploaded stdin-only (never argv,
never logs; asserted in tests), RSA-4096 PKCS12 with round-trip proof,
published-signer check before any key creation, hard refusal to
overwrite a published release (V2, no flag overrides), signer must equal
both the phone key and `ANDROID_CERT_SHA256` (V1), authenticated
encrypted backup with test-restore (V6). The keystore password lives on
the phone (mode 600 in a 700 directory) — anyone with the unlocked phone
plus Termux home has the key; that trust model is stated plainly in
`docs/TERMUX.md`.

## Reporting

There is no dedicated security contact or disclosure policy in the tree
yet (gap, P5). Until one exists, report privately to the repository
owner rather than opening a public issue with exploit detail or any
real bridge lines.
