#!/usr/bin/env bash
# fetch-tor-bundle.sh — download + verify a pinned Tor Expert Bundle
# (SPEC K7/K8) for packaging. Never executes anything it downloads.
#
# Usage:
#   fetch-tor-bundle.sh <target> <output-dir> [--skip-signature]
# Targets:
#   android-arm64-v8a  android-armeabi-v7a
#   linux-x86_64       linux-aarch64
#   macos-x86_64       macos-aarch64
#   windows-x86_64     windows-i686
#
# Verification (fail-closed):
#   1. Tarball SHA-256 must equal the hash pinned below AND the entry
#      in the downloaded sha256sums-signed-build.txt.
#   2. OpenPGP signature on sha256sums-signed-build.txt must verify
#      with the Tor Browser Developers signing key, whose primary
#      fingerprint is pinned below (key fetched via WKD, falling back
#      to hkps://keys.openpgp.org, into an isolated temporary
#      GNUPGHOME; the signing (sub)key must belong to that key).
#      --skip-signature downgrades this step explicitly and labels the
#      result UNVERIFIED — for offline/dev use only, never for release.
#   3. Tar entries must be relative and contain no ".." component.
#
# Pin source: version 16.0.4 is the version already referenced in
# docs/VERIFICATION.md / docs/LIVE-TESTING.md (tor 0.4.9.18). Hashes
# below were taken 2026-12-30 from
# https://dist.torproject.org/torbrowser/16.0.4/sha256sums-signed-build.txt
# and the android-aarch64/android-armv7 tarballs were downloaded and
# hash-checked locally the same day. The sums-file signature could
# NOT be verified in that environment (key fetch blocked), so
# signature verification here is UNVERIFIED until it runs in CI.
# Packaging integration (APK/desktop bundles) is likewise UNVERIFIED
# until CI/device — see scripts/packaging/README.md.
#
# Exit codes: 0 ok · 2 usage · 3 missing tool · 4 download failure ·
#             5 verification failure
set -euo pipefail
umask 077

readonly EX_USAGE=2 EX_TOOL=3 EX_DOWNLOAD=4 EX_VERIFY=5
readonly BUNDLE_VERSION="16.0.4"
readonly DIST_BASE="https://dist.torproject.org/torbrowser/${BUNDLE_VERSION}"
# Tor Browser Developers (signing key) primary fingerprint, per Tor
# Project support docs ("How can I verify Tor Browser's signature?").
readonly SIGNING_KEY_FPR="EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"

die() { printf 'fetch-tor-bundle: %s\n' "$2" >&2; exit "$1"; }
msg() { printf 'fetch-tor-bundle: %s\n' "$*"; }

target="${1:-}"
out_dir="${2:-}"
skip_signature=0
case "${3:-}" in
  "") ;;
  --skip-signature) skip_signature=1 ;;
  *) die "$EX_USAGE" "unknown argument: $3" ;;
esac
[ -n "$target" ] && [ -n "$out_dir" ] \
  || die "$EX_USAGE" "usage: fetch-tor-bundle.sh <target> <output-dir> [--skip-signature]"

# target -> bundle file suffix + pinned SHA-256 (see header for source).
case "$target" in
  android-arm64-v8a)
    bundle="tor-expert-bundle-android-aarch64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="b2f633359e1484912cd4edf5ea1290aebb0a9f3f1993f4efcf73cb8fe3e9b9b0" ;;
  android-armeabi-v7a)
    bundle="tor-expert-bundle-android-armv7-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="b4790014395aa1c0c05a01961069bc71b54a3ba6b50684cf4d78d3327d0a753f" ;;
  linux-x86_64)
    bundle="tor-expert-bundle-linux-x86_64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7" ;;
  linux-aarch64)
    bundle="tor-expert-bundle-linux-aarch64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98" ;;
  macos-x86_64)
    bundle="tor-expert-bundle-macos-x86_64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0" ;;
  macos-aarch64)
    bundle="tor-expert-bundle-macos-aarch64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8" ;;
  windows-x86_64)
    bundle="tor-expert-bundle-windows-x86_64-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9" ;;
  windows-i686)
    bundle="tor-expert-bundle-windows-i686-${BUNDLE_VERSION}.tar.gz"
    pinned_sha256="321a3a27026edbf40d0576515ea0c133b9848e36dd0e4c0e3c318d1704ce9db9" ;;
  *) die "$EX_USAGE" "unknown target: $target" ;;
esac

command -v curl >/dev/null 2>&1 || die "$EX_TOOL" "curl is required"
command -v tar >/dev/null 2>&1 || die "$EX_TOOL" "tar is required"
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "$EX_TOOL" "sha256sum or shasum is required"
  fi
}

mkdir -p "$out_dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"

fetch() { # fetch URL DEST
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 600 -o "$2" "$1" \
    || die "$EX_DOWNLOAD" "download failed: $1"
}

msg "downloading $bundle (pinned Tor Expert Bundle $BUNDLE_VERSION)"
fetch "$DIST_BASE/$bundle" "$work/$bundle"
fetch "$DIST_BASE/sha256sums-signed-build.txt" "$work/sha256sums-signed-build.txt"
fetch "$DIST_BASE/sha256sums-signed-build.txt.asc" "$work/sha256sums-signed-build.txt.asc"

# --- SHA-256: pinned hash and sums-file entry must both match. ---
actual_sha256="$(sha256_of "$work/$bundle")"
[ "$actual_sha256" = "$pinned_sha256" ] \
  || die "$EX_VERIFY" "SHA-256 mismatch for $bundle: got $actual_sha256, pinned $pinned_sha256"
sums_sha256="$(awk -v f="$bundle" '$2 == f {print $1}' "$work/sha256sums-signed-build.txt")"
[ -n "$sums_sha256" ] \
  || die "$EX_VERIFY" "$bundle not listed in sha256sums-signed-build.txt"
[ "$sums_sha256" = "$pinned_sha256" ] \
  || die "$EX_VERIFY" "sums file disagrees with pin for $bundle: sums $sums_sha256, pinned $pinned_sha256"
msg "SHA-256 verified against pin and sha256sums-signed-build.txt"

# --- OpenPGP signature on the sums file (fail-closed). ---
signature_status="UNVERIFIED (--skip-signature)"
if [ "$skip_signature" -eq 0 ]; then
  command -v gpg >/dev/null 2>&1 \
    || die "$EX_TOOL" "gpg is required for signature verification (or pass --skip-signature for dev only)"
  export GNUPGHOME="$work/gnupg"
  mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
  if ! gpg --batch --quiet --auto-key-locate nodefault,wkd \
        --locate-keys torbrowser@torproject.org 2>/dev/null; then
    gpg --batch --quiet --keyserver hkps://keys.openpgp.org \
      --recv-keys "$SIGNING_KEY_FPR" 2>/dev/null \
      || die "$EX_VERIFY" "could not fetch Tor Browser Developers signing key (WKD + keyserver failed)"
  fi
  # The imported key's primary fingerprint must be the pinned one.
  primary_fpr="$(gpg --batch --with-colons --list-keys "$SIGNING_KEY_FPR" 2>/dev/null \
    | awk -F: '$1 == "fpr" {print $10; exit}')"
  [ "$primary_fpr" = "$SIGNING_KEY_FPR" ] \
    || die "$EX_VERIFY" "imported key primary fingerprint $primary_fpr != pinned $SIGNING_KEY_FPR"
  # Every (sub)key fingerprint belonging to that key.
  key_fprs="$(gpg --batch --with-colons --list-keys "$SIGNING_KEY_FPR" 2>/dev/null \
    | awk -F: '$1 == "fpr" {print $10}')"
  status="$(gpg --batch --status-fd 1 --verify \
    "$work/sha256sums-signed-build.txt.asc" \
    "$work/sha256sums-signed-build.txt" 2>/dev/null)" \
    || die "$EX_VERIFY" "OpenPGP signature verification failed for sha256sums-signed-build.txt"
  validsig_fpr="$(printf '%s\n' "$status" \
    | awk '$2 == "VALIDSIG" {print $3; exit}')"
  [ -n "$validsig_fpr" ] \
    || die "$EX_VERIFY" "no VALIDSIG in gpg status output"
  grep -qx "$validsig_fpr" <<<"$key_fprs" \
    || die "$EX_VERIFY" "signing key $validsig_fpr does not belong to pinned key $SIGNING_KEY_FPR"
  signature_status="VERIFIED (signing key $validsig_fpr, primary $SIGNING_KEY_FPR)"
  msg "OpenPGP signature verified: $signature_status"
else
  msg "WARNING: signature verification skipped; result is UNVERIFIED (dev only)"
fi

# --- Safe extraction: relative paths only, no ".." components. ---
listing="$(tar -tzf "$work/$bundle")" \
  || die "$EX_VERIFY" "cannot list $bundle (corrupt archive?)"
if grep -Eq '(^/|(^|/)\.\.(/|$))' <<<"$listing"; then
  die "$EX_VERIFY" "unsafe path in $bundle; refusing to extract"
fi
dest="$out_dir/$target"
rm -rf "$dest"
mkdir -p "$dest"
tar -xzf "$work/$bundle" -C "$dest" --no-same-owner \
  || die "$EX_VERIFY" "extraction failed for $bundle"

# Provenance travels with the extracted tree; nothing here is executed.
{
  printf 'bundle=%s\n' "$bundle"
  printf 'version=%s\n' "$BUNDLE_VERSION"
  printf 'sha256=%s\n' "$actual_sha256"
  printf 'source=%s/%s\n' "$DIST_BASE" "$bundle"
  printf 'signature=%s\n' "$signature_status"
  printf 'label=UNVERIFIED until CI/device packaging run\n'
} >"$dest/.bridgehop-tor-bundle-provenance.txt"

msg "extracted to $dest"
msg "signature: $signature_status"
msg "label: UNVERIFIED until CI/device packaging run (see scripts/packaging/README.md)"
