# Threat model

BridgeHop helps users in Iran (and similarly filtered networks) find Tor
bridges that actually work from their network. That purpose defines the
adversaries. This document states who we defend against, what they can
see or do, what BridgeHop does about it, and — honestly — what it does
not protect against. Controls referenced here are inventoried in
`docs/SECURITY.md` with implementation status; evidence is in
`docs/TRACEABILITY.md`.

## Assets

1. **The user's safety and anonymity** — the fact that they use Tor
   bridges at all, which bridges, and when.
2. **Bridge lines** (especially private/unpublished ones): endpoint,
   fingerprint, `cert=`, fronts/SNIs. A leaked private bridge is a
   burned bridge, and can identify who was given it.
3. **The signing key** (Android keystore + password) and the
   `ANDROID_CERT_SHA256` pin: whoever holds it can ship "updates" that
   every installed copy will accept in place, keeping user data.
4. **GitHub credentials/tokens** with repo or workflows permission.
5. **Measurement integrity**: a false VERIFIED sends a user to a dead or
   hostile bridge; a false "dead" burns a working bridge.

## Adversary 1: ISP / network observer (DPI)

**Capability.** Sees destination IPs, SNI, DNS queries, timing, volume,
and connection patterns from the user's line; can block, reset, throttle,
or cut connections (e.g. after N bytes), poison DNS, and fingerprint
probe patterns. This is the primary adversary (SPEC §10, T11).

**What BridgeHop does.**

- Safety caps by default: ≤12 candidates, 2 concurrent, 250 ms jitter,
  stop after 3 successes/VERIFIED; never auto-tests the full archive.
  A large scan is a loud, distinctive signal; exceeding caps needs
  explicit consent with an ISP-visibility warning (8 locales).
- Cheap S1 probes go to the real front targets (connect host/SNI/HTTP
  Host separated, D5) so the observable traffic resembles the real
  client rather than a bespoke fingerprint — but it is still probing,
  and the UI/docs say so.
- S4 uses socks5h (hostname inside SOCKS): no local DNS query for the
  test target, and system proxies are ignored so traffic cannot silently
  take a different, observable path (T8).
- Placeholder/dummy endpoints are never dialed (T1), avoiding pointless
  observable connections to documentation ranges.
- No telemetry, no phone-home: the only outbound traffic is the probes,
  source fetches, and update check the user triggered.

**Residual risk (stated plainly).** The observer can still see that the
user connected to bridge/front addresses, and S1 TCP/TLS probes to many
endpoints are inherently more visible than ordinary Tor use. BridgeHop
reduces volume and pattern; it cannot make testing invisible. Users on
high-risk lines should prefer small capped runs, private bridges, and
the Termux `--test-bridges` defaults (12/1-at-a-time/stop-after-3).
VPN-flagged results are not representative of the raw ISP path and must
not be used to judge it.

## Adversary 2: censor harvesting bridges

**Capability.** Runs BridgeHop (or reads its public sources) to enumerate
bridges and block them; submits or mirrors poisoned lists; operates
honeypot bridges/fronts that answer probes but log or fail real Tor use.

**What BridgeHop does.**

- Built-in/public lists are treated as already-public; nothing in the
  app publishes a user's private bridges. Private bridges stay on device
  unless the user explicitly exports/shares (QR, file, torrc).
- Verdict honesty defeats honeypot inflation: an open port, an HTTPS
  page, a meek error page, SOCKS success with a dead broker, a captive
  portal (`IsTor=false`), or a wrong cert/fingerprint all end **below**
  VERIFIED with a typed failure code — enforced by the trap suite
  (SIMULATED) and the S2L fingerprint check before S4 data flows.
- Source lists are validated line-by-line (8 MiB cap, only valid lines
  kept); an imported "tested" list is never marked verified (T12
  PARTIAL); one dead/poisoned source never fails the run and the cache
  never shrinks (D2/D10).
- Redacted diagnostics/flight records let users share failure evidence
  without sharing the bridge line itself (T14).

**Residual risk.** Any bridge distributed publicly can be harvested and
blocked; BridgeHop cannot change that. It can only avoid leaking
*private* bridges and avoid certifying hostile ones. Ranking/quarantine
integration that would demote repeatedly-failing (possibly honeypot)
bridges is P4, not yet wired.

## Adversary 3: device seizure / forensic inspection

**Capability.** Physical access to the phone/computer, unlocked or
forensically imaged; reads app data, Termux home, downloads, backups.

**What BridgeHop does.**

- Isolated-tor state is ephemeral: owner-only DataDirectory per test,
  deleted on every exit, `AvoidDiskWrites`, `SafeLogging`; control/SOCKS
  are loopback-only with cookie + SAFECOOKIE auth.
- Redaction keeps bridge secrets out of logs, history views, `Debug`
  output, and Termux `report.json` (hashes only).
- Termux logs are redacted (registered secret values + token-shape
  patterns) and mode 600; the state file holds no secrets; the key
  backup is authenticated-encrypted and test-restored (V6).

**Residual risk (large, stated plainly).** The SQLite library
(`bridgehop.db`) stores raw bridge lines and scan history in plaintext —
that is the product's purpose (a library), and there is currently **no**
at-rest encryption, panic wipe, or discreet mode (SPEC A12 items, P5,
NOT-PRESENT). The Termux keystore password is stored on the phone
(600/700) for unattended re-upload: an unlocked phone + Termux home =
signing key. Exported files and QR codes are unredacted. Users at risk
of seizure should treat the device itself as the boundary: full-disk
encryption, strong lock, minimal library, backups moved off-device.

## Adversary 4: malicious source / malicious bridge line

**Capability.** Controls a mirror, a pasted list, a QR code, or a single
line; tries to make BridgeHop dial internal addresses (SSRF), inject
torrc directives, smuggle PT arguments, crash the parser, or silently
substitute a different bridge (case-collision, truncation, bidi tricks).

**What BridgeHop does.**

- Strict tokenised parsing, reject-not-truncate, exact-token endpoints,
  parameter validation, unknown transports preserved and never probed
  (D7/D14); normalisation is explicit and invalid lines are labelled,
  never silently repaired into another bridge (D15).
- Case-preserving `stable_id` prevents `cert=` case collisions (D21).
- torrc injection rejected (control characters fail validation, one
  `Bridge` line); PT args escaped; no-auth selection rejected when args
  are required; cert required (D8/T13); PT path never quoted (T4).
- Placeholder/reserved ranges never dialed (T1); no range scanning;
  per-probe absolute deadline and bounded stderr drain limit resource
  exhaustion (D24/D8).

**Residual risk.** Private-target blocking *after* DNS resolution
(DNS-rebinding/SSRF guard) is still open (T1 PARTIAL); loopback bridges
remain dialable by design for labs. A malicious line can still make the
user's machine connect to an attacker-chosen public endpoint — that is
what testing a bridge means — within the safety caps.

## Adversary 5: malicious release / compromised build

**Capability.** Ships a trojaned APK/bundle via a compromised CI job,
dependency, or download mirror; or offers upstream builds to fork users.

**What BridgeHop does.**

- Designed pipeline (K1–K6): SHA-pinned actions, least-privilege
  permissions, checksum-verified downloads, keystore only in
  `$RUNNER_TEMP` (deleted `always()`), signed-only Android (missing
  secret = failed job, never a debug APK), signer verified against
  `ANDROID_CERT_SHA256` in CI, `SHA256SUMS` + SBOM + provenance
  attestation, draft releases, published releases immutable (V2).
- Termux verifier independently checks: exactly one signer, signer =
  phone key = `ANDROID_CERT_SHA256` (V1), package `org.bridgehop.app`,
  not debuggable, versionCode increasing, both ABIs, 16 KB alignment,
  `SHA256SUMS`, attestation bound to the recorded commit + workflow
  (V3/V4). Any disagreement fails; there is no warn-only path.
- `cargo deny` gate with justified, expiring exceptions; locked deps.

**Real example — the workflows-permission incident (2026-12-30).**
The rewritten `ci`/`release`/`nightly` workflows (commit `d2e8740`)
could not be pushed: the GitHub App integration returned 403
("Resource not accessible by integration") because it lacks the
`workflows` permission. This is the least-privilege boundary working as
intended — an agent/token that can push code cannot silently change the
release pipeline — but it also means the hardened pipeline is
**OWNER-APPLY / UNVERIFIED**: until the owner applies the workflow files
(or grants the permission), releases are produced by the *old* pipeline
(unpinned actions, top-level `contents: write`, debug-APK fallback,
Python signing patch — AUDIT #12), and no claim in this document about
CI-produced artifacts should be trusted for builds made before then.
The same incident class cuts the other way: anyone who *does* gain
workflows permission can redefine what "release" means, which is why
that permission must be granted narrowly and reviewed like the signing
key itself.

**Residual risk.** Update check still points at upstream
`center2055/BridgeHop` (F7): fork users may be offered upstream builds
with a different signer — Android will refuse an in-place upgrade with a
different signer, but a fresh install would not warn. Owner decision
pending. Desktop bundles have no code-signing guarantee in tree
(maintainer-configured secrets); verify `SHA256SUMS`/attestation.

## Adversary 6: stolen signing key or GitHub token

**Capability.** Exfiltrates the keystore/password (from the phone, a
backup, CI, or a secret leaked into logs/argv) or a token with repo/
workflows/secrets access; publishes a correctly-signed malicious update
or rewrites workflows/secrets.

**What BridgeHop does.**

- Secrets are stdin-only in the Termux flow (never argv, never logs —
  asserted in the hermetic suite), exactly three signing secrets, public
  pin as a repo *variable* so CI and the phone cross-check each other.
- Signing secrets must be unreachable from PR/fork workflows (release
  workflow only; fork runs need approval) — a workflow that reads them
  on untrusted code would exfiltrate the key.
- Published releases are immutable to the autopilot (V2 hard refusal,
  no flag overrides); replacing the signer requires
  `--rotate`/`--import` **and** `--i-understand-key-change`, with the old
  key archived, never deleted. A published signer that the phone does
  not hold stops the run before anything is created or uploaded.
- Authenticated backup (encrypt-then-MAC / `age -p`) with test-restore;
  tampering or a wrong passphrase is detected before decryption.

**Residual risk.** A stolen key is catastrophic and largely
irreversible: Android trusts the signer, so recovery means a new key =
users must uninstall and lose data (see
`docs/ANDROID-DISTRIBUTION.md`), plus out-of-band communication that the
old signer is burned. A stolen workflows-capable token is equivalent
(it can change the pipeline and read secrets it references). Mitigations
are procedural: narrow token scopes, review workflow changes like key
changes, keep the backup passphrase and backup file separate and
off-device, and treat the phone holding the key as a signing HSM —
because, as `docs/TERMUX.md` states, it is one.

## Out of scope

- Tor network-level adversaries (relay correlation, guard discovery):
  BridgeHop tests bridges; it is not a Tor client for browsing and adds
  no anonymity beyond Tor itself.
- Compromised OS, kernel, or hardware; shoulder-surfing; coercion.
- Availability of bridges/fronts against a censor willing to block
  broadly — BridgeHop measures and reports; it cannot unblock.
