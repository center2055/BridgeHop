# Troubleshooting

Symptoms, causes, and fixes, limited to behaviour that exists in the
tree. Where a fix depends on the owner or on hardware, it says so
(BLOCKED / OWNER-APPLY / HARDWARE-PENDING) instead of pretending.

## `pt_missing` / `pt_start_failed` (verify and deep verify)

**Meaning.** `pt_missing`: no pluggable-transport client (lyrebird/
obfs4proxy) was found for a transport that needs one. `pt_start_failed`:
the binary exists but exited or failed its managed-transport handshake
(e.g. `CMETHOD-ERROR`). Neither says anything about the bridge.

**Fix.**

1. Run `bridgehop doctor` (exit 1 = tor missing) to see what the machine
   can actually run; pass explicit paths with `--tor PATH --pt PATH`.
2. Install tor + lyrebird (Tor Expert Bundle on desktop; `pkg install
   tor lyrebird` in Termux — package names UNVERIFIED on current Termux,
   HARDWARE-PENDING). Verify bundle checksums/signatures before use.
3. Transports are read from lyrebird's `CMETHOD` lines at runtime: a
   transport your lyrebird build does not offer is `unsupported`, not
   dead. Check `bridgehop capabilities` for what this build can earn.
4. A PT path containing spaces or non-ASCII (e.g. Persian) characters is
   handled: the engine copies the binary to a space-free path and never
   quotes it in `ClientTransportPlugin` (T4). If you still see a start
   failure, check the binary is executable and matches your CPU/OS.
5. On Android, deep verify is compiled out of the app; use the Termux
   `--test-bridges` flow instead. The app saying so is correct
   behaviour, not a bug.

## Bootstrap stalls: `bootstrap_stall(percent,tag)`

**Meaning.** Isolated tor stopped making progress; `percent` is the last
bootstrap progress and `tag` the last bootstrap tag (parsed by key from
control events). Timeouts: bootstrap total/no-progress 120/45 s, or
240/90 s for snowflake/meek/dnstt/conjure.

Common readings (from the real-PT run, `docs/LIVE-TESTING.md`):

- `bootstrap_stall(2,conn_done_pt)` (obfs4): PT launched but the OR
  connection through it failed (`general SOCKS server failure`). Causes:
  bridge down/blocked, wrong `cert=`, or — as in the dev container —
  egress that is HTTP-proxy-only so no direct connection is possible.
- `bootstrap_stall(10,conn_done)` (snowflake): reached the broker stage
  then broker TLS failed. In a proxy-only environment the error is
  `broker failure tls: first record does not look like a TLS handshake`.
  On a real network, suspect SNI/front blocking or a dead front; every
  front is tried before giving up (D5/T3).
- Stall at a fixed percent with `data_stall(N)` later (e.g.
  `data_stall(16384)`): circuit built, then data cut after N bytes —
  consistent with volume-based filtering. The bridge is **not**
  VERIFIED; try another transport/front.
- `clock_skew`: fix device time sync first; Tor link handshakes fail
  with a skewed clock regardless of the bridge.
- `fingerprint_mismatch`: first hop was not the requested bridge. Treat
  the line as wrong/hostile; never override this.
- `broker_unreachable` / `no_proxy_available` (snowflake): broker or
  proxy pool problem, possibly transient — snowflake matches a new proxy
  per attempt, so a later retry is meaningful.
- `cancelled`: you (or the safety caps) stopped it. Cancelled results
  are excluded from statistics and are not failures.

Remember T3: an S1 cheap-probe failure is inconclusive ("cheap probe
only, real client may still work") and never eliminates a candidate.
Only S4 earns VERIFIED; BOOTSTRAPPED (S3) is not verified.

## Safety caps stopped my scan early

By design (T11): default runs test ≤12 candidates, 2 concurrent,
250 ms jitter, and stop after 3 successes (scan) / 3 VERIFIED (verify);
the rest are reported `Cancelled`. This limits ISP visibility and data
use. To go beyond it you must consent explicitly: CLI `--full-scan`
(and/or `--max-candidates N`), UI full-scan checkbox with its warning,
Termux `--max-candidates N` (>12 needs consent). Never auto-test a full
archive on a monitored line; see `docs/THREAT-MODEL.md` (ISP observer).

## Source list empty, stale, or offline

Fetched lists are cached with a 7-day freshness TTL; age and stale state
are shown in CLI and UI (D16). Offline, the stale cache is served and
labelled stale — results are still usable, but bridges may have rotated.
The cache never shrinks and writes are atomic (D2/D10); if a fetch
returns garbage, only valid bridge lines are kept (8 MiB cap). One dead
mirror/source never fails the whole run. If everything is empty, check
connectivity/DNS first (`dns_failure`/`dns_poisoned` are typed codes),
then retry; do not delete the cache to "fix" staleness — a fresh fetch
replaces it safely.

## Termux autopilot

Full reference: `docs/TERMUX.md`. Status: SIMULATED-verified (103/103
hermetic suite), HARDWARE-PENDING on a real phone; shellcheck NOT RUN.

- Exit codes: 0 ok · 2 usage · 3 missing tool/login · 4 signing/key
  refusal · 5 build/CI failure · 6 verification failure · 7
  published-release refusal. Start with `--doctor` (changes nothing),
  `--dry-run` (prints the plan), `--status` (recorded state).
- Exit 4 is usually V1/V6 protection: a published signer exists that the
  phone does not hold, the signer disagrees with `ANDROID_CERT_SHA256`,
  or you tried to replace a key without `--rotate`/`--import` **and**
  `--i-understand-key-change` (`--yes` never implies it). Do not work
  around this casually — changing signer breaks in-place upgrades for
  every user.
- Exit 7 (V2): the target release is already published and will not be
  overwritten; no flag overrides this, including `--yes --force`. Bump
  the version instead.
- Interrupted runs resume from `~/.bridgehop-termux/state` (no secrets in
  it); an interrupted secret upload (`upload_pending=1`) finishes on the
  next run, and a build is resumed by recorded run ID + commit SHA (V3:
  foreign runs are never adopted).
- Package bootstrap failures: one mirror retry is automatic, then use
  `termux-change-repo` (interactive). Package names (`apksigner`,
  `aapt`, `lyrebird`, …) are UNVERIFIED on current Termux — if one does
  not exist under that name, that is a known HARDWARE-PENDING unknown,
  not user error; report the exact `pkg` output.
- Secrets come from environment/hidden prompt/stdin only, never argv.
  If `GH_TOKEN`/`BACKUP_PASS` appear in a log, treat them as burned and
  rotate; logs are redacted and mode 600 by design, so a leak means a
  bug worth reporting (without the secret itself).

## Workflows cannot be pushed (OWNER-APPLY)

**Symptom.** Pushing `.github/workflows/{ci,release,nightly}.yml` fails
with 403 "Resource not accessible by integration", while ordinary code
pushes and PR #1 work.

**Cause.** The GitHub App integration lacks the `workflows` permission.
This is least-privilege working as intended, but it BLOCKS the P2
pipeline: the rewritten workflows (commit `d2e8740`, K1–K6/K9/K10) are
not on GitHub and their execution is UNVERIFIED.

**Fix (owner only).** Either grant the App the workflows permission on
`ysa-py/BridgeHop`, or apply the three workflow files manually as the
repository owner, then watch the first CI/release runs end-to-end
(including the Android signed-only job and the Windows test step, whose
earlier failure root cause is UNVERIFIED). Until then, releases come
from the old pipeline — do not claim SHA-pinned actions, signer
verification, `SHA256SUMS`/SBOM/attestation, or draft-only publishing
for such builds. See `docs/THREAT-MODEL.md` for why this permission is
treated like the signing key.

## Desktop app does not build: gdk / WebKitGTK, and CSP

- `cargo clippy/test --workspace` failing in `gdk-sys` with
  "`gdk-3.0` pkg-config package absent" is an environment problem, not a
  code warning: Linux needs the WebKitGTK/GTK dev packages (exact list
  in the release workflow). Core+CLI build and test without them:
  `cargo test -p bridgehop-core -p bridgehop-cli --all-features`.
  In the dev container the app crate is BLOCKED for this reason, so
  app-only code (e.g. the D9 run-id registry test) is NOT RUN locally.
- Blank window / blocked resources after enabling the strict CSP (D20):
  the policy is `default-src 'self'` with connect-src limited to
  self/IPC and `https://api.github.com`. If a legitimate feature needs
  another origin, extend the CSP deliberately in
  `src-tauri/tauri.conf.json` and note it in `docs/SECURITY.md` — do not
  set CSP to `null` to make the symptom disappear. CSP runtime behaviour
  is currently UNVERIFIED (app not built in the container).
- `open_external` refusing a link: only `https://` URLs are handed to
  the OS; `file:`, custom schemes, and bare hosts are refused by design.
  The update check pointing at upstream `center2055/BridgeHop` is a
  known open decision (F7), not a CSP issue.

## Results look wrong

- Reliability below 100% after failures is correct (D1): every eligible
  probe counts, ranked by Wilson lower bound, so 1/1 ≈ 0.207 ranks below
  98/100 ≈ 0.930. Cancelled probes never count.
- A bridge that deep-failed disappearing from "working" exports is the
  D3 fix, not data loss; its history row remains.
- The same bridge appearing twice in the Library after upgrade is the
  D21 case-preserving `stable_id` change; old rows are kept, never
  merged or dropped (see `docs/DATABASE-MIGRATIONS.md`).
- REACHABLE but not VERIFIED is the honest S1 label. Run
  `bridgehop verify` (real tor/lyrebird, direct egress) for verification;
  see `docs/LIVE-TESTING.md`.
