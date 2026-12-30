# Android distribution

How BridgeHop is shipped on Android, what guarantees users get on upgrade,
and the open decision about Android developer verification. This document
records the decision space; it does **not** register any identity or
package name, and no registration has been done on the owner's behalf
(spec K10).

## One shipping path (K9)

- The **Tauri Android build is the sole Android shipping path**. The APK is
  built in CI from a clean checkout by `.github/workflows/release.yml`
  (universal `arm64-v8a` + `armeabi-v7a`), release-signed, and attached to
  the GitHub release. There is no second Android build (no separate
  Gradle/Kotlin app, no debug-signed APK: if the signing secrets are
  missing, the Android CI job fails and no APK is published).
- **Package ID: `org.bridgehop.app`** (from `identifier` in
  `src-tauri/tauri.conf.json`). CI verifies the built APK actually carries
  this package ID before upload.
- **Signer:** exactly one signer, whose SHA-256 certificate fingerprint
  must match the `ANDROID_CERT_SHA256` repository variable, verified in CI
  with `apksigner` before upload. The APK must not be debuggable, must
  contain both ABIs, and must pass the 16 KB page-alignment check
  (`zipalign -c -P 16 -v 4`).

## Upgrades preserve data

Android allows an in-place upgrade — keeping the app's private data
(bridge library, scan history, settings) — only when the new APK has the
**same package ID and the same signing certificate** as the installed one,
and a **higher `versionCode`**. BridgeHop guarantees all three:

- package ID is fixed as above;
- the release keystore is the single signing identity (losing it, or
  changing it, would force users to uninstall and lose their data — treat
  the keystore backup as critical);
- `versionCode` is derived from the release version as
  `major*1000000 + minor*1000 + patch` (e.g. `1.2.15` → `1002015`), so it
  strictly increases with every release. Minor/patch are capped at 999 by
  CI validation to keep that true. Pre-release versions are not shipped
  as APKs, because `1.2.15-rc1` and `1.2.15` would share a versionCode.

Users install by sideloading the APK from the GitHub release. They should
verify the download against the release's `SHA256SUMS` and, where
possible, the build-provenance attestation before installing.

## Android developer verification (2027 rollout) — UNVERIFIED

> The claims in this section come from the project spec and public
> reporting at the time of writing; they have **not** been re-verified
> against Google's current documentation. Treat dates, thresholds and
> flow details as **UNVERIFIED** until checked against primary sources.

- Google has announced a developer-verification programme under which,
  rolling out from **2027 (UNVERIFIED)**, apps installed on certified
  Android devices — including sideloaded apps — must be associated with a
  verified developer identity, and package names must be registered to
  that identity.
- Sideloading is expected to remain possible through an "advanced flow"
  with additional warnings/friction for unverified developers
  (**UNVERIFIED** details).
- A limited-distribution path for small audiences (reported as up to
  **50 devices, UNVERIFIED**) may exist for hobbyist/student developers
  without full identity verification. That would not cover BridgeHop's
  intended audience in Iran.
- Registration would link a real-world identity (government ID, and
  typically a fee and contact details) to the `org.bridgehop.app` package
  and signing key.

### Why this is a hard decision for BridgeHop specifically

BridgeHop is a censorship-circumvention tool for users in Iran. Linking a
named individual's verified identity to its package name and signing
certificate creates a durable, public association between that person and
a tool whose purpose is evading state filtering. That is a personal-safety
and legal-risk decision for the owner, not a routine release-engineering
step. It also cannot be undone cleanly: once a package is registered to
an identity, transferring or abandoning it has consequences for existing
users' upgrade path (same package + same signer, above).

### Options left to the owner

No option has been chosen and **no registration has been performed**.
Plausible options, to be evaluated once Google's rules are final and
verified from primary sources:

1. **Register** under the owner's (or a project's legal entity's)
   identity, accepting the identity-linking risk, to keep sideloading as
   frictionless as possible for users.
2. **Do not register**; rely on the advanced sideload flow (if it remains
   available as reported) and document the extra steps for users in
   Persian, accepting more friction and scarier warnings.
3. **Limited distribution** if the reported small-audience path exists and
   fits — likely too small for the intended audience.
4. **Alternative distribution channels** that do not depend on certified-
   device verification (e.g. F-Droid-style repositories, direct APK
   mirrors), noting users on certified devices may still hit the
   verification gate at install time (**UNVERIFIED**).

Whichever option is chosen, the package ID and signing key must not
change casually: doing so breaks in-place upgrades and strands existing
users' data. If a change ever becomes unavoidable, it needs a migration
plan (export/import of the bridge library) shipped *before* the switch.

## Checklist before any registration decision

- [ ] Re-verify the programme's current rules, dates and flows from
      Google's primary documentation; update this file and remove the
      UNVERIFIED markers only then.
- [ ] Owner explicitly decides, understanding the identity-linking risk.
- [ ] Confirm the exact package ID and signing-certificate fingerprint to
      register (`org.bridgehop.app`, fingerprint in the
      `ANDROID_CERT_SHA256` variable) — registering the wrong key is
      effectively irreversible for upgrades.
- [ ] Prepare Persian user-facing install instructions for whichever
      flow users will actually see.
