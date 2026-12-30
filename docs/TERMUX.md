# BridgeHop Termux autopilot

`scripts/termux/bridgehop-termux.sh` — one command on Android/Termux that
installs, logs in, manages the signing key, sets GitHub secrets, backs the key
up, builds in CI, watches the run, downloads, verifies, and reports
(SPEC §11). It can also test Tor bridges for real on the phone
(`--test-bridges`). Bash only; no Python. The state engine is bash because no
Rust CLI cross-compile for Termux is provided yet.

> **Status: HARDWARE-PENDING (partial field evidence).** First phone run
> 2026-12-31 (owner's Termux): bootstrap ran, device login was started and
> interrupted, and `--doctor` reported gh/git/openssl/keytool/apksigner/
> aapt/jq/curl/unzip/zip/tar/sha256sum/cmp/base64/zipalign present,
> **readelf MISSING despite binutils 2.47**, tor/lyrebird absent, gh not
> authenticated. Earlier, git was broken by `libcrypto.so.4` linkage until
> `pkg upgrade`/reinstall. Fixes for all four findings are in the script
> (llvm-readelf fallback, exact `pkg install -y tor lyrebird` guidance +
> bootstrap install, device-login steps with clean Ctrl-C resume, broken-
> linkage preflight with automatic repair). A completed phone bridge test
> and publish remain HARDWARE-PENDING. Hermetic suite
> `scripts/termux/test_bridgehop_termux.sh`: **132 passed, 0 failed**
> (2026-12-31, incl. field-finding regressions). `bash -n` clean.
> **Shellcheck: NOT RUN** this milestone (binary absent).

## One command

```sh
# Interactive (human steps: GitHub device login once, storage popup once,
# backup passphrase once, tapping Install, explicit --publish):
bash bridgehop-termux.sh --publish

# Unattended (no human steps; publish is still an explicit flag):
GH_TOKEN=… BACKUP_PASS=… bash bridgehop-termux.sh --publish --yes
```

Pipeline: install → log in → key → secrets → backup → build → watch →
download → verify → report. Every stage is idempotent and resumable via the
state file (`~/.bridgehop-termux/state`, key=value, whitelisted keys, no
secrets, atomic replace). An interrupted secret upload is recorded
(`upload_pending=1`) and finished on the next run; an interrupted build is
resumed by its recorded run ID + commit SHA.

Without `--version`, the version is derived by bumping the patch of the
latest published release. Without `--publish`, the verified draft is left
unpublished and the APK path is reported for manual install
(`termux-open <apk>`, then tap Install).

## Flags

| Flag | Meaning |
|---|---|
| *(none)* | full autopilot |
| `--doctor` | check tools/login/state, change nothing |
| `--dry-run` | print the plan, change nothing |
| `--self-test` | offline checks (normalize/redact/backup round-trip + tamper) |
| `--status` | show recorded state |
| `--watch ID` | follow a CI run (binding checked, V3) |
| `--verify FILE` | verify one APK |
| `--test-bridges [FILE]` | real isolated-tor bridge test (file, stdin/paste, or `$BRIDGEHOP_BRIDGE_SOURCES` URLs) |
| `--recheck` | retest saved VERIFIED bridges; S4 again ≥10 min later ⇒ STABLE |
| `--restore FILE` | restore an encrypted key backup |
| `--import FILE` | import a keystore/backup as the signing key |
| `--publish` | publish the verified draft (explicit only; `--yes` never implies it) |
| `--yes` | answer yes to ordinary confirmations (never key change, never publish, never overwrite published) |
| `--tag` | push a `v*` tag instead of `workflow_dispatch` |
| `--version vX.Y.Z` | release version |
| `--repo owner/name` | repository (default: git remote, else `ysa-py/BridgeHop`) |
| `--rotate` | create a new signing key (needs the flag below) |
| `--reupload` | re-upload signing secrets from the local key (then stop, unless `--publish`) |
| `--i-understand-key-change` | required to replace an existing signer; `--yes` does **not** imply it |
| `--open-issue` | file the generated `fix-request-<run>.md` as a GitHub issue |
| `--force` | proceed despite failing commit checks / UNVERIFIED 16 KB alignment (never overrides V2) |
| `--max-candidates N` | bridge-test cap (default 12; >12 needs consent) |
| `--help` | usage |

Exit codes: **0** ok · **2** usage · **3** missing tool/login ·
**4** signing/key refusal · **5** build/CI failure ·
**6** verification failure · **7** published-release refusal.

Environment: `GH_TOKEN`, `BACKUP_PASS` (secrets — environment, hidden prompt,
or stdin only, **never argv, never logs**), `BH_LANG=fa|en`,
`BRIDGEHOP_HOME`, `BRIDGEHOP_REPO`, `BRIDGEHOP_VERSION`,
`BRIDGEHOP_READELF` (readelf/llvm-readelf override; default accepts either),
`BRIDGEHOP_SKIP_BOOTSTRAP=1` (CI/dev: skip Termux package bootstrap; also
implied off-Termux for `--doctor`/`--dry-run`/`--self-test`/`--status`/
`--verify`, which never install anything).

## Bootstrap

First a **broken-linkage preflight**: present-but-unrunnable git/openssl/gh
(field: `CANNOT LINK EXECUTABLE "git": library "libcrypto.so.4" not found`
after a partial `pkg upgrade`) triggers the exact repair —
`pkg update -y`, `pkg upgrade -y`,
`pkg install --reinstall -y openssl git` — automatically, then re-checks;
if still broken it stops naming `termux-change-repo` instead of failing
obscurely downstream. `--doctor` reports the same as `BROKEN …` with the
repair commands (it changes nothing).

Missing packages are then installed non-interactively (`pkg update -y`,
one mirror retry, then a pointer to `termux-change-repo`, which is
interactive): `gh git openssl-tool apksigner aapt jq curl unzip zip tar
coreutils diffutils`, `openjdk-21` (falls back to `openjdk-17`), and
`llvm` when neither `readelf` nor `llvm-readelf` exists (**Termux binutils
ships no readelf** — field-verified; `llvm-readelf` is accepted everywhere
readelf was used, including the 16 KB alignment check). For bridge tests,
`tor` and `lyrebird` are installed individually so one failure cannot
block the other; if the `lyrebird` package is unavailable the fallback
candidate `obfs4proxy` is tried (obfs4 only, other PTs `UNSUPPORTED`,
never "dead"). Optional `termux-api` (wake lock, notification, storage
popup). `--doctor` prints the exact fix per missing tool, e.g.
`pkg install -y llvm`, `pkg install -y tor lyrebird`. Which transports the
Termux `lyrebird` build offers is read from `CMETHOD` at runtime.

Device login prints step-by-step guidance first (open
<https://github.com/login/device>, enter the one-time code, choose the
recommended credential-helper option, never paste a token into the
terminal); Ctrl-C during login exits 130 with a resume hint — re-running
the same command resumes.

## Signing key and secrets

Exactly three secrets, matching what the release workflow reads:
`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEY_ALIAS`, `ANDROID_KEYSTORE_PASSWORD`.
There is deliberately **no** `ANDROID_KEY_PASSWORD`: the workflow uses one
password for store + key, so the keystore is RSA-4096 PKCS12 created with a
single random password, proven to open both the store and the private key,
with a byte-for-byte base64 round-trip proof before upload. The public cert
pin is the repo **variable** `ANDROID_CERT_SHA256` (uppercase colon-separated
hex, as `apksigner` prints it; comparisons normalize case/colons).

Before creating any key, the signer of the latest **published** APK is read
(`gh release download` + `apksigner`). If a published signer exists and the
phone does not hold that key — or the check itself fails — the script stops
(exit 4) and creates/uploads nothing. The same refusal applies if the
variable or secrets already exist without a local key. Replacing a signer
requires `--rotate`/`--import` **and** `--i-understand-key-change`; the old
key is archived under `~/.bridgehop-termux/key/archive-<timestamp>/`, never
deleted. Secret upload is stdin-only (`gh secret set NAME < value`), then
confirmed with `gh secret list` and by reading the variable back.

The keystore password is stored on the phone at
`~/.bridgehop-termux/key/keystore-password` (mode 600, inside a 700
directory) so re-uploads and verification can work unattended; it is included
in the encrypted backup. Anyone with the unlocked phone + Termux home has the
key — that is the trust model of signing from the phone, stated plainly.

### Backup (authenticated encryption)

`openssl enc` cannot do AEAD modes (verified in the container:
`enc: AEAD ciphers not supported`), so:

- If `age` is present, the run is interactive, and `BACKUP_PASS` is unset:
  `age -p` (authenticated). `age` cannot read a passphrase from env/stdin,
  so unattended runs use:
- tar.gz + `openssl enc -aes-256-cbc -pbkdf2` (200k iterations) with
  **encrypt-then-MAC**: HMAC-SHA256 over header+ciphertext, MAC key derived
  separately (different PBKDF2 salt). Tampering or a wrong passphrase is
  detected **before** decryption.
- Legacy plain AES-CBC backups (`Salted__` header, the old V6 flaw) still
  restore, with a warning; re-backup afterwards to get authentication.

Every backup is **test-restored** (decrypt, manifest SHA-256 check, cert
opens) before it counts as done. `--restore`/`--import`/`--reupload` are
supported; restoring over a different existing signer needs
`--i-understand-key-change`. A copy is placed in shared `Download/` when
storage permission was granted — move it off the phone.

## Build, verify, publish — V1–V6 design

The script refuses to build a commit with failing checks (unless `--force`),
dispatches `release.yml` via `workflow_dispatch` with a `version` input
(value `vX.Y.Z`; or pushes the `v*` tag with `--tag`), records run ID +
commit SHA + ref + event + dispatch time **before** dispatching, and shows
live job/step names while watching.

- **V1 — signer agreement.** The APK signer must equal **both** the phone key
  **and** `ANDROID_CERT_SHA256`. Any disagreement fails verification
  (exit 6); there is no warn-only path. Debug-signed and debuggable APKs,
  wrong package (expected `org.bridgehop.app`), non-increasing
  `versionCode`, and missing `arm64-v8a`/`armeabi-v7a` native libs also fail.
  16 KB alignment is checked with `zipalign -c -P 16`, else ELF `LOAD`
  alignment via `readelf`/`llvm-readelf`, else reported **UNVERIFIED** (blocks `--publish`
  unless `--force`). `SHA256SUMS` must list and match the APK, and
  `gh attestation verify` must bind it to the recorded commit
  (`--source-digest`) and the release workflow (`--signer-workflow`);
  `BRIDGEHOP_REQUIRE_ATTESTATION=0` downgrades that to an explicit
  UNVERIFIED warning, for use only while the workflow emits no attestation.
- **V2 — published releases are immutable.** If the target release is already
  published, the script refuses (exit 7) before touching key/secrets/build.
  No flag overrides this — not `--yes`, not `--force`. The only success path
  is idempotent resume of this autopilot's own recorded publish, which
  re-downloads and re-verifies the public asset byte-for-byte. Publishing
  happens only with `--publish`, only from a draft, only after all checks
  pass and all expected assets (version-bound APK + `SHA256SUMS`) are
  present; afterwards the public asset is re-downloaded and re-verified.
- **V3 — run binding.** A run is followed only if head SHA, ref, and event
  match the recorded dispatch binding, checked on every poll. Other active
  runs are never adopted (their `workflow_dispatch` inputs are not readable
  via the API, so they cannot be verified); the autopilot dispatches its own
  bound run instead.
- **V4 — asset binding.** Downloads prefer artifacts of exactly the recorded
  run (`gh run download <id>`). The fallback is release assets whose names
  contain the version, then bound by `SHA256SUMS` + attestation
  source-digest. An APK asset not containing the version is refused.
- **V5 — honest fakes.** The test fake `gh` returns JSON and executes the
  real `jq` binary for every `--jq` filter, so filter bugs fail tests.
- **V6 — exactly one signer + authenticated backup.** Multi-signer APKs are
  rejected (all signer digests are parsed, not just the first); backups are
  authenticated as described above, with the legacy restore path kept.

Self-healing is limited to safe actions: enabling a disabled workflow,
re-uploading secrets when CI reports them missing, and re-running failed
jobs for transient-looking failures (max 2). Everything else produces a
redacted `fix-request-<run>.md`; `--open-issue` files it. Logs are redacted
(registered secret values plus token-shape patterns) and mode 600.

**Workflow contract this script expects** (owned by the release-pipeline
work, not this script): `release.yml` accepts `workflow_dispatch` with a
`version` input (`vX.Y.Z`) and `v*` tags; fails the Android job when signing
secrets are absent (never a debug APK); verifies the signer against
`ANDROID_CERT_SHA256` in CI; uploads a version-named universal APK +
`SHA256SUMS` as run artifacts and draft-release assets; emits provenance
attestations. Signing secrets must be unreachable from PR/fork workflows:
keep them as repository secrets referenced only by the release workflow,
never by `pull_request` workflows, and require approval for fork PR runs —
a workflow that reads these secrets on untrusted code would exfiltrate the
signing key. (Enforcement lives in the workflow files; this is the
requirement statement.)

## Bridge tests (`--test-bridges`, `--recheck`)

Real test from the phone's own network; **nothing is uploaded**. Input from
a file, stdin/paste, or `$BRIDGEHOP_BRIDGE_SOURCES` (comma-separated URLs,
fetched only when you set them). Lines are normalized (BOM/zero-width/bidi
controls stripped, Persian/Arabic digits → ASCII, fullwidth `：`/`＝`,
`meek_azure` → `meek_lite`) and strictly validated; invalid lines are
`INVALID_CONFIG`, never silently repaired into a different bridge.

Transports are detected from `lyrebird` CMETHOD lines at runtime
(`TOR_PT_*` managed-transport environment), or the `obfs4proxy` fallback
(obfs4 only) when lyrebird is absent; a transport not offered is
`UNSUPPORTED`, **not** dead. Clock skew, direct-network reachability,
and VPN/tunnel interfaces are checked first and warned about (VPN results are
not representative of the raw ISP path).

Per bridge: one isolated `tor` with its own owner-only `DataDirectory`
(`mktemp -d`, 700), `SocksPort`/`ControlPort` on `127.0.0.1:auto`,
`ControlPortWriteToFile`, cookie authentication, `UseBridges`, a single
`Bridge` line, `ClientTransportPlugin … exec <lyrebird|obfs4proxy>` with an **unquoted,
space-free** path, `SafeLogging`, `AvoidDiskWrites`. S3 = bootstrap 100%
(control port / log). S4 = real data via `curl --socks5-hostname` (socks5h,
system proxies bypassed) to `check.torproject.org/api/ip` (`IsTor: true`)
plus a payload download (`$BRIDGEHOP_PAYLOAD_URL`). Only S4 is `VERIFIED`;
bootstrap-only is `BOOTSTRAPPED`, never upgraded.

Defaults are safety-capped: 12 candidates, 1 at a time, jitter between
tests, stop after 3 `VERIFIED`, worst-case data budget shown up front;
larger scans need explicit consent. Output is a Persian/English table
(`BH_LANG=fa|en`), `working-bridges.txt` containing **only** VERIFIED/STABLE
lines, and a redacted `report.json` (bridge-line hashes only — no endpoints,
fingerprints, SNI/fronts, or certs). `--recheck` retests saved bridges; S4
again in a later session ≥10 minutes after first verification ⇒ `STABLE`
(S5). This bash engine is the Termux state engine until a Rust CLI build for
Termux exists; verdict names follow SPEC §7.

## Tests

```sh
bash scripts/termux/test_bridgehop_termux.sh   # 132 assertions, hermetic
bash -n scripts/termux/bridgehop-termux.sh     # syntax
# shellcheck: NOT RUN (not installed in the dev container)
```

Covered: V1 (variable and phone-key mismatch), V2 (published overwrite
refused even with `--yes --force`, nothing dispatched/uploaded/edited),
V3 (mismatched `--watch` refused; foreign active run never adopted),
V4 (run-artifact and version-bound release-asset paths; unbound asset
refused), V5 (real `jq` behind fake `gh --jq`), V6 (multi-signer rejected;
backup tamper detected; legacy AES-CBC backup restores), secret upload via
stdin with no secret in argv/stdout/stderr/logs, interrupted-upload resume,
rotate refusal without `--i-understand-key-change`, published-signer and
failed-check refusals, transient rerun, fix-request + `--open-issue`,
attestation failure blocking publish, bridge normalization/UNSUPPORTED/
INVALID_CONFIG/redacted report/`--recheck` STABLE, field findings
(llvm-readelf fallback + alignment, exact tor/lyrebird pkg guidance,
broken-git doctor + bootstrap auto-repair + bridge-package install,
obfs4proxy fallback, login guidance + Ctrl-C exit 130), and exit codes for
`--doctor`/`--dry-run`/`--self-test`/`--status`/`--verify`/`--help`.

Not covered (HARDWARE-PENDING / UNVERIFIED): a completed phone bridge
test/publish, real `gh` device login completion against GitHub, real `keytool` RSA-4096 generation
(the stub produces a real PKCS12 via openssl at 2048-bit for speed), real
`apksigner`/`aapt` output parsing beyond the documented formats, real
`tor`/`lyrebird` bootstrap, and shellcheck.
