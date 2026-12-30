#!/usr/bin/env bash
# bridgehop-termux.sh — BridgeHop Termux autopilot (SPEC §11, V1–V6).
#
# One command on Android/Termux:
#   install -> log in -> key -> secrets -> backup -> build -> watch ->
#   download -> verify -> report        (idempotent, resumable via state file)
#
# Human steps only: GitHub device login once (none if GH_TOKEN is set),
# storage popup once, backup passphrase once (none if BACKUP_PASS is set),
# tapping Install, and publishing / changing the signing key (explicit flags).
# Unattended:  GH_TOKEN=… BACKUP_PASS=… bash bridgehop-termux.sh --publish --yes
#
# Secrets come from the environment, hidden prompts or stdin only — never
# from argv, and they are never written to logs (see redact()).
# No Python. State engine is bash (no Rust CLI cross-compile is provided yet).
#
# Exit codes: 0 ok · 2 usage · 3 missing tool/login · 4 signing/key refusal
#             5 build/CI failure · 6 verification failure
#             7 published-release refusal (V2, no flag overrides this)
set -euo pipefail
umask 077

readonly EX_OK=0 EX_USAGE=2 EX_TOOL=3 EX_KEY=4 EX_CI=5 EX_VERIFY=6 EX_PUBLISHED=7
readonly EXPECTED_PACKAGE_DEFAULT="org.bridgehop.app"
readonly SECRET_NAMES="ANDROID_KEYSTORE_BASE64 ANDROID_KEY_ALIAS ANDROID_KEYSTORE_PASSWORD"
# NOTE: there is deliberately no ANDROID_KEY_PASSWORD secret. The release
# workflow reads one password (ANDROID_KEYSTORE_PASSWORD) for store + key,
# so the keystore is created with a single password opening both.

BH_HOME="${BRIDGEHOP_HOME:-$HOME/.bridgehop-termux}"
STATE_FILE="$BH_HOME/state"
KEY_DIR="$BH_HOME/key"
KEYSTORE="$KEY_DIR/bridgehop-release.p12"
KEY_PASS_FILE="$KEY_DIR/keystore-password"
KEY_ALIAS_FILE="$KEY_DIR/key-alias"
BACKUP_DIR="$BH_HOME/backup"
LOG_DIR="$BH_HOME/logs"
DL_DIR="$BH_HOME/downloads"
BRIDGE_DIR="$BH_HOME/bridges"
REPO="${BRIDGEHOP_REPO:-}"
VERSION="${BRIDGEHOP_VERSION:-}"
LANG_SEL="${BH_LANG:-en}"

MODE="autopilot"          # autopilot|doctor|dry-run|self-test|status|watch|verify|test-bridges|recheck|restore|import
MODE_ARG=""
OPT_YES=0 OPT_PUBLISH=0 OPT_TAG=0 OPT_ROTATE=0 OPT_REUPLOAD=0 OPT_OPEN_ISSUE=0
OPT_FORCE=0 OPT_KEY_CHANGE=0
MAX_CANDIDATES="${BRIDGEHOP_MAX_CANDIDATES:-12}"
STOP_AFTER="${BRIDGEHOP_STOP_AFTER:-3}"
POLL_SECS="${BRIDGEHOP_POLL_SECS:-15}"
JITTER_SECS="${BRIDGEHOP_JITTER_SECS:-2}"
LOG_FILE=""
WAKE_LOCKED=0
declare -A STATE=()
# Values that must never reach stdout/stderr/logs/argv. Registered as learned.
REDACT_VALUES=()

# ---------------------------------------------------------------- utilities
msg() { # bilingual-ish status line; fa only where it matters most (tables)
  printf '%s\n' "$*"
  if [ -n "$LOG_FILE" ]; then printf '%s\n' "$(redact "$*")" >>"$LOG_FILE"; fi
}
warn() { printf 'WARN: %s\n' "$(redact "$*")" >&2; [ -n "$LOG_FILE" ] && printf 'WARN: %s\n' "$(redact "$*")" >>"$LOG_FILE"; return 0; }
err() { printf 'ERROR: %s\n' "$(redact "$*")" >&2; }
die() { local code="$1"; shift; err "$*"; exit "$code"; }

redact() {
  local s="$1" v
  for v in "${REDACT_VALUES[@]:-}"; do
    [ -n "$v" ] && s="${s//"$v"/[REDACTED]}"
  done
  # Generic token shapes, in case a tool echoes one we did not register.
  s="$(printf '%s' "$s" | sed -E \
    -e 's/(gh[pousr]_[A-Za-z0-9]{20,})/[REDACTED]/g' \
    -e 's/(github_pat_[A-Za-z0-9_]{20,})/[REDACTED]/g' \
    -e 's/(Bearer )[A-Za-z0-9._-]{16,}/\1[REDACTED]/g')"
  printf '%s' "$s"
}
register_secret() { [ -n "${1:-}" ] && REDACT_VALUES+=("$1"); return 0; }

have() { command -v "$1" >/dev/null 2>&1; }
# Field finding 2026-12-31: Termux binutils 2.47 ships no readelf, so
# llvm-readelf (pkg: llvm) is an accepted fallback everywhere. An explicit
# BRIDGEHOP_READELF override is authoritative (broken-readelf workaround).
readelf_cmd() {
  if [ -n "${BRIDGEHOP_READELF:-}" ]; then
    have "$BRIDGEHOP_READELF" && { printf '%s' "$BRIDGEHOP_READELF"; return 0; }
    return 1
  fi
  if have readelf; then printf 'readelf'
  elif have llvm-readelf; then printf 'llvm-readelf'
  else return 1; fi
}
pkg_for_cmd() { # command -> exact Termux package that provides it
  case "$1" in
    openssl) printf 'openssl-tool' ;;
    keytool) printf 'openjdk-21' ;;
    sha256sum|base64) printf 'coreutils' ;;
    cmp) printf 'diffutils' ;;
    readelf|llvm-readelf) printf 'llvm' ;;
    *) printf '%s' "$1" ;;
  esac
}
# Broken shared-library linkage (field: git died with
# 'CANNOT LINK EXECUTABLE "git": library "libcrypto.so.4" not found' after a
# partial pkg upgrade). A present-but-unrunnable tool is not "installed".
broken_linkage() { # echoes space-separated broken tools among git/openssl/gh
  local c out=""
  for c in git openssl gh; do
    have "$c" || continue
    # openssl takes 'version', not '--version'.
    if [ "$c" = openssl ]; then
      openssl version >/dev/null 2>&1 || out="$out $c"
    else
      "$c" --version >/dev/null 2>&1 || out="$out $c"
    fi
  done
  printf '%s' "${out# }"
}
print_linkage_repair() { # print_linkage_repair [prefix]
  local p="${1:-bootstrap}"
  msg "$p: repair (exact commands):"
  msg "$p:   pkg update -y"
  msg "$p:   pkg upgrade -y"
  msg "$p:   pkg install --reinstall -y openssl git"
  msg "$p: if that still fails, switch mirror and repeat:"
  msg "$p:   termux-change-repo"
}
print_login_guidance() {
  msg "login: GitHub device login — do this:"
  msg "login:   1. gh shows a one-time code (and may open a browser)."
  msg "login:   2. Open https://github.com/login/device in your browser."
  msg "login:   3. Enter the code, sign in, and authorize GitHub CLI."
  msg "login:   4. If asked about the expiring token / credential helper,"
  msg "login:      choose the recommended option (press Enter)."
  msg "login:   5. Come back here and wait — do NOT paste any token here."
  msg "login: interrupted (Ctrl-C)? Re-run the same command; it resumes."
}
is_termux() {
  case "${PREFIX:-}" in *com.termux*) return 0 ;; esac
  [ -d /data/data/com.termux ] && return 0
  return 1
}
is_tty() { [ -t 0 ] && [ -t 1 ]; }
now_epoch() { date +%s; }
stamp() { date +%Y%m%d-%H%M%S; }

confirm() { # confirm "question" — --yes answers yes; non-tty answers no.
  [ "$OPT_YES" = 1 ] && return 0
  is_tty || return 1
  local ans=""
  printf '%s [y/N] ' "$1" >&2
  read -r ans || return 1
  case "$ans" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}
prompt_hidden() { # prompt_hidden VAR "label" — hidden prompt, never argv/log
  local var="$1" label="$2" val=""
  is_tty || return 1
  printf '%s: ' "$label" >&2
  IFS= read -rs val || return 1
  printf '\n' >&2
  printf -v "$var" '%s' "$val"
  register_secret "$val"
}

ensure_dirs() {
  mkdir -p "$BH_HOME" "$KEY_DIR" "$BACKUP_DIR" "$LOG_DIR" "$DL_DIR" "$BRIDGE_DIR"
  chmod 700 "$BH_HOME" "$KEY_DIR" "$BACKUP_DIR" "$BRIDGE_DIR" 2>/dev/null || true
}
start_log() {
  ensure_dirs
  LOG_FILE="$LOG_DIR/autopilot-$(stamp).log"
  : >"$LOG_FILE"; chmod 600 "$LOG_FILE" 2>/dev/null || true
  msg "BridgeHop Termux autopilot — log: $LOG_FILE"
}
notify() {
  if have termux-notification; then
    termux-notification --title "BridgeHop" --content "$1" >/dev/null 2>&1 || true
  fi
}
cleanup() {
  if [ "$WAKE_LOCKED" = 1 ] && have termux-wake-unlock; then
    termux-wake-unlock >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# ------------------------------------------------------------- state engine
# Plain key=value, whitelisted keys, atomic replace, never contains secrets.
state_load() {
  STATE=()
  [ -f "$STATE_FILE" ] || return 0
  local k v
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case "$k" in
      step|key_alias|cert_sha256|backup_file|backup_format|backup_cert|\
      secrets_cert|upload_pending|run_id|run_sha|run_ref|run_event|version|\
      release_tag|dispatch_epoch|rerun_count|published_tag|published_sha256|\
      published_version_code|verified_apk|verified_sha256|last_session|\
      autofix_done) STATE["$k"]="$v" ;;
      *) : ;; # ignore anything unexpected (hostile/corrupt state is data)
    esac
  done <"$STATE_FILE"
}
state_save() {
  ensure_dirs
  local tmp="$STATE_FILE.tmp.$$" k
  : >"$tmp"; chmod 600 "$tmp"
  for k in "${!STATE[@]}"; do printf '%s=%s\n' "$k" "${STATE[$k]}" >>"$tmp"; done
  mv -f "$tmp" "$STATE_FILE"
}
state_set() { STATE["$1"]="$2"; state_save; }
state_get() { printf '%s' "${STATE[$1]:-}"; }

norm_cert() { # any cert digest form -> lowercase hex, no separators
  printf '%s' "$1" | tr -d ':[:space:]' | tr 'A-F' 'a-f'
}
cert_colon() { # lowercase hex -> AA:BB:… (form stored in ANDROID_CERT_SHA256)
  printf '%s' "$1" | tr 'a-f' 'A-F' | sed -E 's/(..)/\1:/g; s/:$//'
}
sha256_of() { sha256sum "$1" | awk '{print $1}'; }

usage() {
  cat <<'EOF'
Usage: bridgehop-termux.sh [mode] [flags]

One command (autopilot): install -> login -> key -> secrets -> backup ->
build -> watch -> download -> verify -> report. Idempotent and resumable.
Unattended: GH_TOKEN=… BACKUP_PASS=… bash bridgehop-termux.sh --publish --yes

Modes:
  (none)              full autopilot
  --doctor            check tools/login/state, change nothing
  --dry-run           print the plan, change nothing
  --self-test         offline internal checks (normalize/redact/backup)
  --status            show recorded state
  --watch ID          follow a recorded CI run (binding checked, V3)
  --verify FILE       verify one APK (signature/signer/package/ABI/…)
  --test-bridges [F]  real isolated-tor S4 test of bridge lines (file,
                      stdin/paste, or $BRIDGEHOP_BRIDGE_SOURCES URLs)
  --recheck           retest saved VERIFIED bridges (S5 -> STABLE)
  --restore FILE      restore encrypted key backup
  --import FILE       import a keystore/backup as the signing key
Flags:
  --publish           publish the verified draft release (explicit only)
  --yes               answer yes to ordinary confirmations (NOT key change,
                      NOT publishing, NOT overwriting a published release)
  --tag               push a v* tag instead of workflow_dispatch
  --version vX.Y.Z    release version (default: bump latest published patch)
  --repo owner/name   GitHub repository (default: git remote or ysa-py/BridgeHop)
  --rotate            create a NEW signing key (needs key-change flag below)
  --reupload          re-upload signing secrets from the local key
  --i-understand-key-change
                      required for --rotate/--import replacing an existing
                      signer; --yes does NOT imply this
  --open-issue        file the generated fix-request as a GitHub issue
  --force             proceed despite failing commit checks / unverified
                      16 KB alignment (never overrides V2)
  --max-candidates N  bridge-test cap (default 12; >12 needs consent)
  --help              this text

Environment: GH_TOKEN, BACKUP_PASS (secrets; env/hidden prompt/stdin only),
  BH_LANG=fa|en, BRIDGEHOP_HOME, BRIDGEHOP_REPO, BRIDGEHOP_VERSION,
  BRIDGEHOP_READELF (readelf/llvm-readelf override; default: either),
  BRIDGEHOP_SKIP_BOOTSTRAP=1 (CI/dev: skip Termux package bootstrap).
Exit codes: 0 ok, 2 usage, 3 missing tool/login, 4 signing/key refusal,
  5 build/CI failure, 6 verification failure, 7 published-release refusal.
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --doctor) MODE="doctor" ;;
      --dry-run) MODE="dry-run" ;;
      --self-test) MODE="self-test" ;;
      --status) MODE="status" ;;
      --recheck) MODE="recheck" ;;
      --watch) MODE="watch"; shift; [ $# -gt 0 ] || die "$EX_USAGE" "--watch needs a run ID"; MODE_ARG="$1" ;;
      --verify) MODE="verify"; shift; [ $# -gt 0 ] || die "$EX_USAGE" "--verify needs an APK file"; MODE_ARG="$1" ;;
      --restore) MODE="restore"; shift; [ $# -gt 0 ] || die "$EX_USAGE" "--restore needs a backup file"; MODE_ARG="$1" ;;
      --import) MODE="import"; shift; [ $# -gt 0 ] || die "$EX_USAGE" "--import needs a file"; MODE_ARG="$1" ;;
      --test-bridges)
        MODE="test-bridges"
        if [ $# -gt 1 ]; then case "$2" in -*) : ;; *) shift; MODE_ARG="$1" ;; esac; fi ;;
      --publish) OPT_PUBLISH=1 ;;
      --yes) OPT_YES=1 ;;
      --tag) OPT_TAG=1 ;;
      --rotate) OPT_ROTATE=1 ;;
      --reupload) OPT_REUPLOAD=1 ;;
      --open-issue) OPT_OPEN_ISSUE=1 ;;
      --force) OPT_FORCE=1 ;;
      --i-understand-key-change) OPT_KEY_CHANGE=1 ;;
      --version) shift; [ $# -gt 0 ] || die "$EX_USAGE" "--version needs vX.Y.Z"; VERSION="$1" ;;
      --repo) shift; [ $# -gt 0 ] || die "$EX_USAGE" "--repo needs owner/name"; REPO="$1" ;;
      --max-candidates) shift; [ $# -gt 0 ] || die "$EX_USAGE" "--max-candidates needs N"; MAX_CANDIDATES="$1" ;;
      --help|-h) usage; exit "$EX_OK" ;;
      *) err "unknown argument: $1"; usage >&2; exit "$EX_USAGE" ;;
    esac
    shift
  done
  case "$MAX_CANDIDATES" in ''|*[!0-9]*) die "$EX_USAGE" "--max-candidates must be a number" ;; esac
  if [ -n "$VERSION" ]; then
    case "$VERSION" in v*) : ;; *) VERSION="v$VERSION" ;; esac
    grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$VERSION" \
      || die "$EX_USAGE" "version must look like vX.Y.Z (got: $VERSION)"
  fi
  if [ "$OPT_ROTATE" = 1 ] && [ "$MODE" != "autopilot" ]; then
    die "$EX_USAGE" "--rotate only applies to the autopilot mode"
  fi
}

# ---------------------------------------------------------------- bootstrap
# package -> command it provides. Field-verified 2026-12-31 on the owner's
# phone: gh/git/openssl/keytool/apksigner/aapt/jq/curl/unzip/zip/tar/
# sha256sum/cmp/base64/zipalign present; binutils 2.47 provides NO readelf
# (use llvm -> llvm-readelf); tor/lyrebird absent until installed here.
PKG_UPDATED=0
pkg_update_once() {
  [ "$PKG_UPDATED" = 1 ] && return 0
  # One mirror retry (termux-change-repo is an interactive picker, so
  # unattended we retry pkg update once and say so).
  if ! pkg update -y; then
    warn "pkg update failed (mirror?); retrying once — if this persists run: termux-change-repo"
    pkg update -y || die "$EX_TOOL" "pkg update failed twice; switch mirror with termux-change-repo and re-run"
  fi
  PKG_UPDATED=1
}
# Detect present-but-unrunnable git/openssl/gh (broken libcrypto linkage)
# and repair automatically; never fail obscurely downstream.
bootstrap_preflight_linkage() {
  local broken; broken="$(broken_linkage)"
  [ -n "$broken" ] || return 0
  warn "broken tool linkage detected:$broken (present but cannot run — e.g. libcrypto.so.4 not found after a partial pkg upgrade)"
  print_linkage_repair "bootstrap"
  msg "bootstrap: attempting automatic repair…"
  pkg update -y && pkg upgrade -y \
    && pkg install --reinstall -y openssl git \
    || warn "automatic linkage repair did not complete"
  PKG_UPDATED=1
  broken="$(broken_linkage)"
  if [ -n "$broken" ]; then
    print_linkage_repair "bootstrap"
    die "$EX_TOOL" "tool(s) still broken:$broken — run the repair commands above (termux-change-repo if the mirror is stale), then re-run this script"
  fi
  msg "bootstrap: linkage repaired (git/openssl run again)"
}
# Bridge-test packages, installed individually so one failure cannot block
# the other. lyrebird name is field-UNVERIFIED; obfs4proxy is the fallback
# candidate (obfs4 only). Failure = UNSUPPORTED transports, never "dead".
install_bridge_packages() {
  if ! have tor; then
    pkg_update_once
    msg "bootstrap: installing tor (bridge tests)…"
    pkg install -y tor \
      || warn "tor install failed; bridge tests will report UNSUPPORTED. Fix: pkg install -y tor"
  fi
  if ! have lyrebird && ! have obfs4proxy; then
    pkg_update_once
    msg "bootstrap: installing lyrebird (pluggable transports)…"
    if ! pkg install -y lyrebird; then
      warn "lyrebird package install failed; trying fallback candidate obfs4proxy (obfs4 only)"
      pkg install -y obfs4proxy \
        || warn "no pluggable-transport package installed; PT bridges will report UNSUPPORTED (not dead). Fix: pkg install -y lyrebird"
    fi
  fi
  have tor && msg "bootstrap: tor present"
  if have lyrebird; then msg "bootstrap: lyrebird present"
  elif have obfs4proxy; then msg "bootstrap: obfs4proxy present (fallback; obfs4 only, other PTs UNSUPPORTED)"
  else warn "bootstrap: no PT binary; PT bridges UNSUPPORTED. Fix: pkg install -y tor lyrebird"; fi
  return 0
}
bootstrap() { # bootstrap [need-bridges]
  if [ "${BRIDGEHOP_SKIP_BOOTSTRAP:-0}" = 1 ]; then
    msg "bootstrap: skipped (BRIDGEHOP_SKIP_BOOTSTRAP=1)"; return 0
  fi
  if ! is_termux; then
    msg "bootstrap: not Termux — skipping pkg install (use --doctor to check tools)"
    return 0
  fi
  have pkg || die "$EX_TOOL" "Termux 'pkg' not found; cannot bootstrap"
  bootstrap_preflight_linkage
  if have termux-wake-lock; then termux-wake-lock >/dev/null 2>&1 && WAKE_LOCKED=1 || true; fi
  if have termux-setup-storage && [ ! -d "$HOME/storage" ] && is_tty; then
    msg "bootstrap: requesting storage permission (one-time Android popup)…"
    termux-setup-storage || warn "storage setup declined; backups stay in Termux home"
  fi
  local pkgs="" p
  # core: pkg:command pairs (no binutils: it ships no readelf on Termux)
  local pairs="gh:gh git:git openssl-tool:openssl apksigner:apksigner aapt:aapt
               jq:jq curl:curl unzip:unzip zip:zip tar:tar coreutils:sha256sum
               diffutils:cmp"
  for p in $pairs; do have "${p#*:}" || pkgs="$pkgs ${p%%:*}"; done
  if ! have keytool; then
    # openjdk-21 preferred, 17 accepted (workflow uses 17; either signs fine)
    pkgs="$pkgs openjdk-21"
  fi
  # 16 KB alignment ELF check: readelf or llvm-readelf, else pkg llvm.
  readelf_cmd >/dev/null || pkgs="$pkgs llvm"
  if [ -n "$pkgs" ]; then
    msg "bootstrap: installing:$pkgs"
    pkg_update_once
    # shellcheck disable=SC2086 # $pkgs is a deliberate word list of pkg names
    if ! pkg install -y $pkgs; then
      case "$pkgs" in *openjdk-21*)
        warn "install failed; retrying with openjdk-17 instead of openjdk-21"
        # shellcheck disable=SC2086
        pkg install -y ${pkgs/openjdk-21/openjdk-17} \
          || die "$EX_TOOL" "pkg install failed; see output above" ;;
        *) die "$EX_TOOL" "pkg install failed; see output above" ;;
      esac
    fi
  else
    msg "bootstrap: all core packages already present"
  fi
  if [ "${1:-}" = "need-bridges" ]; then install_bridge_packages; fi
  have termux-notification || pkg install -y termux-api >/dev/null 2>&1 || true
  msg "bootstrap: done"
}

require_tools() { # require_tools cmd… — exit 3 naming the missing set + fix
  local missing="" pkgs="" c
  for c in "$@"; do
    have "$c" || { missing="$missing $c"; pkgs="$pkgs $(pkg_for_cmd "$c")"; }
  done
  [ -z "$missing" ] \
    || die "$EX_TOOL" "missing required tool(s):$missing — fix on Termux: pkg install -y$pkgs"
}

# ------------------------------------------------------------------- github
resolve_repo() {
  if [ -z "$REPO" ] && have git; then
    local url=""
    url="$(git remote get-url origin 2>/dev/null || true)"
    case "$url" in
      *github.com[:/]*)
        REPO="${url##*github.com[:/]}"; REPO="${REPO%.git}" ;;
    esac
  fi
  [ -n "$REPO" ] || REPO="ysa-py/BridgeHop"
  case "$REPO" in */*) : ;; *) die "$EX_USAGE" "repo must be owner/name (got: $REPO)" ;; esac
}
gh_login() {
  require_tools gh jq
  if [ -n "${GH_TOKEN:-}" ]; then
    register_secret "$GH_TOKEN"; export GH_TOKEN
    gh auth status >/dev/null 2>&1 \
      || die "$EX_TOOL" "GH_TOKEN is set but 'gh auth status' failed; check the token (needs repo + workflow scopes)"
    msg "login: GH_TOKEN from environment (no device login needed)"
    return 0
  fi
  if gh auth status >/dev/null 2>&1; then
    msg "login: already authenticated with gh"; return 0
  fi
  if is_tty; then
    msg "login: starting GitHub device login (one-time human step)…"
    print_login_guidance
    # Clean Ctrl-C: explain resume instead of dying mid-prompt obscurely.
    trap 'msg "login: interrupted (Ctrl-C). Nothing was changed; re-run the same command to resume login."; exit 130' INT
    local rc=0
    gh auth login --hostname github.com --git-protocol https --web || rc=$?
    trap - INT
    [ "$rc" = 0 ] || die "$EX_TOOL" "gh auth login failed or was interrupted (exit $rc); re-run the same command to resume — see https://github.com/login/device"
    msg "login: authenticated"
  else
    print_login_guidance
    die "$EX_TOOL" "not logged in and no GH_TOKEN; run this script in a terminal once for device login, or set GH_TOKEN"
  fi
}
gh_json() { # gh_json <jq-filter> <gh args…> — real jq via gh --jq (V5)
  local filter="$1"; shift
  gh "$@" --jq "$filter"
}

# --------------------------------------------------------------- signing key
key_alias() {
  if [ -f "$KEY_ALIAS_FILE" ]; then cat "$KEY_ALIAS_FILE";
  else printf '%s' "${BRIDGEHOP_KEY_ALIAS:-bridgehop}"; fi
}
key_password() { # prints password to stdout of caller only; never logged
  [ -f "$KEY_PASS_FILE" ] && cat "$KEY_PASS_FILE"
}
# cert digest (lowercase hex) of a keystore; password via env, never argv.
keystore_cert() { # keystore_cert FILE ALIAS PASSWORD
  local file="$1" alias="$2" pass="$3" out=""
  out="$(BH_KS_PASS="$pass" keytool -list -v -keystore "$file" -alias "$alias" \
          -storepass:env BH_KS_PASS 2>/dev/null)" || return 1
  printf '%s\n' "$out" | sed -n 's/.*SHA256:[[:space:]]*//p' | head -n1 \
    | tr -d ':[:space:]' | tr 'A-F' 'a-f' | grep -E '^[0-9a-f]{64}$'
}
phone_cert() { # cert of the local key, or empty
  if [ -f "$KEYSTORE" ] && [ -f "$KEY_PASS_FILE" ]; then
    keystore_cert "$KEYSTORE" "$(key_alias)" "$(key_password)" || true
  fi
}
variable_cert() { # ANDROID_CERT_SHA256 repo variable (public), or empty
  local v=""
  v="$(gh variable get ANDROID_CERT_SHA256 --repo "$REPO" \
        --json name,value --jq '.value' 2>/dev/null || true)"
  [ -n "$v" ] && norm_cert "$v"
  return 0
}
secret_names_present() {
  gh secret list --repo "$REPO" --json name --jq '.[].name' 2>/dev/null || true
}

# Signer(s) of an APK via apksigner. Prints one lowercase hex digest per line.
apk_signers() { # apk_signers FILE — fails if apksigner rejects the APK
  local out=""
  out="$(apksigner verify --verbose --print-certs "$1" 2>/dev/null)" || return 1
  printf '%s\n' "$out" \
    | sed -n 's/.*certificate SHA-256 digest:[[:space:]]*//p' \
    | tr -d ':' | awk '{print tolower($1)}' | grep -E '^[0-9a-f]{64}$' || true
}
apk_signer_dn() {
  apksigner verify --print-certs "$1" 2>/dev/null \
    | sed -n 's/.*certificate DN:[[:space:]]*//p' | head -n1
}

# Read the signer of the latest *published* APK before creating any key.
# Sets PUBLISHED_CERT / PUBLISHED_TAG_FOUND / PUBLISHED_VCODE.
# Returns: 0 = determined (cert may be empty if no published APK exists),
#          1 = check FAILED (caller must create nothing).
PUBLISHED_CERT="" PUBLISHED_TAG_FOUND="" PUBLISHED_VCODE=""
check_latest_published_signer() {
  PUBLISHED_CERT="" PUBLISHED_TAG_FOUND="" PUBLISHED_VCODE=""
  local tag="" asset="" tmp=""
  tag="$(gh_json '[.[] | select(.isDraft == false)][0].tagName // empty' \
          release list --repo "$REPO" --limit 30 \
          --json tagName,isDraft,isPrerelease,publishedAt)" || return 1
  if [ -z "$tag" ]; then
    msg "signer check: no published release yet — no existing signer to protect"
    return 0
  fi
  PUBLISHED_TAG_FOUND="$tag"
  asset="$(gh_json '[.assets[].name | select(test("\\.apk$"))][0] // empty' \
            release view "$tag" --repo "$REPO" --json assets)" || return 1
  if [ -z "$asset" ]; then
    warn "signer check: latest published release $tag has no APK asset; nothing to compare"
    return 0
  fi
  tmp="$(mktemp -d)"
  if ! gh release download "$tag" --repo "$REPO" --pattern "$asset" --dir "$tmp" >/dev/null 2>&1; then
    rm -rf "$tmp"; return 1
  fi
  local signers=""
  signers="$(apk_signers "$tmp/$asset")" || { rm -rf "$tmp"; return 1; }
  [ -n "$signers" ] || { rm -rf "$tmp"; return 1; }
  PUBLISHED_CERT="$(printf '%s\n' "$signers" | head -n1)"
  if have aapt; then
    PUBLISHED_VCODE="$(aapt dump badging "$tmp/$asset" 2>/dev/null \
      | sed -n "s/.*versionCode='\([0-9]*\)'.*/\1/p" | head -n1 || true)"
    [ -n "$PUBLISHED_VCODE" ] && state_set published_version_code "$PUBLISHED_VCODE"
  fi
  rm -rf "$tmp"
  msg "signer check: latest published APK ($tag/$asset) signer ${PUBLISHED_CERT:0:16}…"
  return 0
}

archive_old_key() { # never delete an old key: move it aside, timestamped
  [ -f "$KEYSTORE" ] || return 0
  local dest; dest="$KEY_DIR/archive-$(stamp)"
  mkdir -p "$dest"; chmod 700 "$dest"
  mv "$KEYSTORE" "$dest/bridgehop-release.p12"
  [ -f "$KEY_PASS_FILE" ] && mv "$KEY_PASS_FILE" "$dest/keystore-password"
  [ -f "$KEY_ALIAS_FILE" ] && mv "$KEY_ALIAS_FILE" "$dest/key-alias"
  warn "previous signing key archived at $dest (never deleted)"
}

create_key() { # RSA-4096 PKCS12, one password for store+key, round-trip proof
  require_tools keytool openssl
  ensure_dirs
  local alias="${BRIDGEHOP_KEY_ALIAS:-bridgehop}" pass="" tmp cert=""
  pass="$(openssl rand -hex 24)"
  register_secret "$pass"
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  msg "key: generating RSA-4096 PKCS12 keystore (alias: $alias)…"
  BH_KS_PASS="$pass" keytool -genkeypair -keystore "$tmp/key.p12" \
    -storetype PKCS12 -alias "$alias" -keyalg RSA -keysize 4096 \
    -validity 10000 -dname "CN=BridgeHop" \
    -storepass:env BH_KS_PASS -keypass:env BH_KS_PASS >/dev/null 2>&1 \
    || { rm -rf "$tmp"; die "$EX_KEY" "keytool failed to generate the keystore"; }
  # Prove the single password opens BOTH store and private key.
  cert="$(keystore_cert "$tmp/key.p12" "$alias" "$pass")" \
    || { rm -rf "$tmp"; die "$EX_KEY" "new keystore does not open with its password"; }
  if have openssl; then
    BH_KS_PASS="$pass" openssl pkcs12 -in "$tmp/key.p12" \
      -passin env:BH_KS_PASS -nocerts -nodes -out /dev/null 2>/dev/null \
      || { rm -rf "$tmp"; die "$EX_KEY" "private key does not open with the store password"; }
  fi
  # Byte-for-byte base64 round-trip proof (no line breaks), before upload.
  local b64=""
  b64="$(base64 -w0 "$tmp/key.p12" 2>/dev/null || base64 "$tmp/key.p12" | tr -d '\n')"
  register_secret "$b64"
  printf '%s' "$b64" | base64 -d >"$tmp/roundtrip.p12" 2>/dev/null \
    || { rm -rf "$tmp"; die "$EX_KEY" "base64 round-trip decode failed"; }
  cmp -s "$tmp/key.p12" "$tmp/roundtrip.p12" \
    || { rm -rf "$tmp"; die "$EX_KEY" "base64 round-trip is not byte-for-byte identical"; }
  msg "key: base64 round-trip verified byte-for-byte; cert ${cert:0:16}…"
  mv "$tmp/key.p12" "$KEYSTORE"; chmod 600 "$KEYSTORE"
  printf '%s' "$pass" >"$KEY_PASS_FILE"; chmod 600 "$KEY_PASS_FILE"
  printf '%s' "$alias" >"$KEY_ALIAS_FILE"; chmod 600 "$KEY_ALIAS_FILE"
  rm -rf "$tmp"
  state_set key_alias "$alias"
  state_set cert_sha256 "$cert"
  state_set upload_pending 1   # cleared only after secrets confirmed in GitHub
  state_set step key-created
}

# Decide key state. Hard rules:
#  - published signer exists and phone lacks that key  -> stop (exit 4)
#  - published-signer check fails                      -> create nothing
#  - secrets/variable exist but no local key           -> stop
#  - replacing a signer needs --rotate/--import AND --i-understand-key-change
#    (--yes never implies it)
ensure_key() {
  local phone="" varcert="" secrets=""
  phone="$(phone_cert)"
  if [ "$OPT_ROTATE" = 1 ]; then
    [ "$OPT_KEY_CHANGE" = 1 ] || die "$EX_KEY" \
      "--rotate changes the signing key and needs --i-understand-key-change (--yes does not imply it). Existing users could not upgrade."
    check_latest_published_signer || die "$EX_KEY" \
      "could not determine the published APK signer; creating nothing"
    archive_old_key
    create_key
    warn "key ROTATED: new signer $(state_get cert_sha256 | cut -c1-16)… — upgrades from the old signer will be rejected by Android"
    return 0
  fi
  if [ -n "$phone" ]; then
    state_set cert_sha256 "$phone"; state_set key_alias "$(key_alias)"
    msg "key: existing phone key found, cert ${phone:0:16}…"
    return 0
  fi
  if [ -f "$KEYSTORE" ]; then
    die "$EX_KEY" "a keystore exists at $KEYSTORE but does not open (missing/wrong password file); refusing to replace it — restore from backup or use --rotate --i-understand-key-change"
  fi
  # No local key: only create one if no signer identity exists anywhere.
  check_latest_published_signer || die "$EX_KEY" \
    "could not determine the published APK signer; creating nothing (fix network/login and re-run)"
  if [ -n "$PUBLISHED_CERT" ]; then
    die "$EX_KEY" "a published APK is signed by ${PUBLISHED_CERT:0:16}… but this phone does not hold that key. Refusing to silently replace the signer: restore the backup (--restore) or explicitly rotate (--rotate --i-understand-key-change)."
  fi
  varcert="$(variable_cert)"
  if [ -n "$varcert" ]; then
    die "$EX_KEY" "repo variable ANDROID_CERT_SHA256 already pins signer ${varcert:0:16}… but this phone has no key. Restore the backup or explicitly rotate."
  fi
  secrets="$(secret_names_present)"
  if grep -qx 'ANDROID_KEYSTORE_BASE64' <<<"$secrets"; then
    die "$EX_KEY" "signing secrets already exist in GitHub but this phone has no key. Restore the backup or explicitly rotate; refusing to overwrite the signer."
  fi
  create_key
}

upload_secrets() { # stdin only; confirm by listing afterwards
  local phone="" b64="" pass="" alias=""
  phone="$(phone_cert)"
  [ -n "$phone" ] || die "$EX_KEY" "no usable local key to upload"
  # Uploading a key that differs from the published signer is a key change.
  if [ -z "$PUBLISHED_CERT" ]; then
    check_latest_published_signer || die "$EX_KEY" \
      "could not determine the published APK signer; uploading nothing"
  fi
  if [ -n "$PUBLISHED_CERT" ] && [ "$PUBLISHED_CERT" != "$phone" ] \
     && [ "$OPT_KEY_CHANGE" != 1 ]; then
    die "$EX_KEY" "local key (${phone:0:16}…) differs from the published signer (${PUBLISHED_CERT:0:16}…); uploading would change the CI signer. Needs --i-understand-key-change."
  fi
  alias="$(key_alias)"; pass="$(key_password)"
  register_secret "$pass"
  b64="$(base64 -w0 "$KEYSTORE" 2>/dev/null || base64 "$KEYSTORE" | tr -d '\n')"
  register_secret "$b64"
  # Round-trip proof on the exact bytes being uploaded.
  local tmp; tmp="$(mktemp -d)"; chmod 700 "$tmp"
  if ! { printf '%s' "$b64" | base64 -d >"$tmp/rt.p12" 2>/dev/null \
    && cmp -s "$KEYSTORE" "$tmp/rt.p12"; }; then
    rm -rf "$tmp"; die "$EX_KEY" "keystore base64 round-trip failed; uploading nothing"
  fi
  rm -rf "$tmp"
  state_set upload_pending 1
  msg "secrets: uploading ANDROID_KEYSTORE_BASE64 / ANDROID_KEY_ALIAS / ANDROID_KEYSTORE_PASSWORD via stdin…"
  printf '%s' "$b64"   | gh secret set ANDROID_KEYSTORE_BASE64   --repo "$REPO" >/dev/null \
    || die "$EX_KEY" "gh secret set ANDROID_KEYSTORE_BASE64 failed (upload_pending kept; re-run resumes)"
  printf '%s' "$alias" | gh secret set ANDROID_KEY_ALIAS          --repo "$REPO" >/dev/null \
    || die "$EX_KEY" "gh secret set ANDROID_KEY_ALIAS failed (upload_pending kept; re-run resumes)"
  printf '%s' "$pass"  | gh secret set ANDROID_KEYSTORE_PASSWORD  --repo "$REPO" >/dev/null \
    || die "$EX_KEY" "gh secret set ANDROID_KEYSTORE_PASSWORD failed (upload_pending kept; re-run resumes)"
  # Public cert pin as a repo variable (not a secret).
  printf '%s' "$(cert_colon "$phone")" \
    | gh variable set ANDROID_CERT_SHA256 --repo "$REPO" >/dev/null \
    || die "$EX_KEY" "gh variable set ANDROID_CERT_SHA256 failed"
  local present="" name
  present="$(secret_names_present)"
  for name in $SECRET_NAMES; do
    grep -qx "$name" <<<"$present" \
      || die "$EX_KEY" "secret $name not confirmed by 'gh secret list' after upload"
  done
  [ "$(variable_cert)" = "$phone" ] \
    || die "$EX_KEY" "ANDROID_CERT_SHA256 variable does not match the phone key after upload"
  state_set secrets_cert "$phone"
  state_set upload_pending 0
  state_set step secrets-uploaded
  msg "secrets: confirmed present in GitHub; ANDROID_CERT_SHA256 pinned to phone key"
}

# -------------------------------------------------------------------- backup
# Authenticated encryption. `openssl enc` cannot do AEAD (verified:
# "enc: AEAD ciphers not supported"), so:
#   * age present + interactive + no BACKUP_PASS -> `age -p` (authenticated).
#     age cannot read a passphrase from env/stdin, so unattended runs use:
#   * tar.gz + openssl enc -aes-256-cbc -pbkdf2 (200k iters) with
#     encrypt-then-MAC: HMAC-SHA256 over header+ciphertext, MAC key derived
#     separately (different PBKDF2 salt). Tampering is detected BEFORE
#     decryption. Legacy plain AES-CBC backups (Salted__ header) still
#     restore, with a warning that they are unauthenticated.
get_backup_pass() { # get_backup_pass [confirm]
  if [ -n "${BACKUP_PASS:-}" ]; then register_secret "$BACKUP_PASS"; export BACKUP_PASS; return 0; fi
  local p1="" p2=""
  prompt_hidden p1 "Backup passphrase" \
    || die "$EX_TOOL" "no BACKUP_PASS and no terminal to prompt on"
  if [ "${1:-}" = "confirm" ]; then
    prompt_hidden p2 "Repeat backup passphrase" || die "$EX_TOOL" "passphrase prompt failed"
    [ "$p1" = "$p2" ] || die "$EX_KEY" "backup passphrases do not match"
  fi
  BACKUP_PASS="$p1"; export BACKUP_PASS; register_secret "$BACKUP_PASS"
}
hmac_sha256_hex() { # hmac_sha256_hex KEYFILE DATAFILE… (key <= 64 bytes)
  local keyfile="$1"; shift
  local tmp; tmp="$(mktemp -d)"; chmod 700 "$tmp"
  local -a kb=()
  # shellcheck disable=SC2207 # od output is decimal bytes, word-split intended
  kb=($(od -An -tu1 "$keyfile"))
  local i b
  : >"$tmp/ipad"; : >"$tmp/opad"
  for i in $(seq 0 63); do
    b="${kb[$i]:-0}"
    # shellcheck disable=SC2059 # octal byte escapes are the format
    printf "\\$(printf '%03o' $((b ^ 0x36)))" >>"$tmp/ipad"
    # shellcheck disable=SC2059
    printf "\\$(printf '%03o' $((b ^ 0x5c)))" >>"$tmp/opad"
  done
  cat "$tmp/ipad" "$@" | openssl dgst -sha256 -binary >"$tmp/inner"
  cat "$tmp/opad" "$tmp/inner" | openssl dgst -sha256 | awk '{print $NF}'
  rm -rf "$tmp"
}
mac_key_file() { # mac_key_file SALT_HEX OUTFILE — PBKDF2 via openssl enc -P
  local salt="$1" out="$2" msalt="" printed="" keyhex=""
  msalt="$(printf '%s:mac' "$salt" | sha256sum | cut -c1-16)"
  printed="$(openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -S "$msalt" \
              -pass env:BACKUP_PASS -P </dev/null 2>/dev/null)" || return 1
  keyhex="$(printf '%s\n' "$printed" | sed -n 's/^key=//p' | tr 'A-F' 'a-f')"
  [ "${#keyhex}" = 64 ] || return 1
  register_secret "$keyhex"
  printf '%s' "$keyhex" | sed 's/../\\x&/g' >"$out.esc"
  # Materialise bytes without putting the key in argv: printf %b reads file.
  printf '%b' "$(cat "$out.esc")" >"$out"
  rm -f "$out.esc"; chmod 600 "$out"
}
backup_encrypt() { # backup_encrypt TAR_GZ OUTFILE -> prints format
  local tarball="$1" out="$2"
  if have age && [ -z "${BACKUP_PASS:-}" ] && is_tty; then
    msg "backup: encrypting with age -p (authenticated, passphrase prompt)…"
    age -p -o "$out" "$tarball" || die "$EX_KEY" "age encryption failed"
    printf 'age-passphrase'; return 0
  fi
  get_backup_pass confirm
  local tmp salt mac
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  salt="$(openssl rand -hex 8)"
  openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -S "$salt" \
    -pass env:BACKUP_PASS -in "$tarball" -out "$tmp/cipher" \
    || { rm -rf "$tmp"; die "$EX_KEY" "backup encryption failed"; }
  printf 'BRIDGEHOP-BACKUP-1\nformat=openssl-aes256cbc-pbkdf2-hmac-sha256\nsalt=%s\n' \
    "$salt" >"$tmp/header"
  mac_key_file "$salt" "$tmp/mackey" || { rm -rf "$tmp"; die "$EX_KEY" "MAC key derivation failed"; }
  mac="$(hmac_sha256_hex "$tmp/mackey" "$tmp/header" "$tmp/cipher")"
  { cat "$tmp/header"; printf 'mac=%s\n' "$mac"; cat "$tmp/cipher"; } >"$out"
  chmod 600 "$out"; rm -rf "$tmp"
  printf 'openssl-aes256cbc-pbkdf2-hmac-sha256'
}
backup_decrypt() { # backup_decrypt FILE OUT_TAR_GZ_OR_RAW — verifies MAC first
  local file="$1" out="$2" magic=""
  magic="$(head -c 21 "$file" 2>/dev/null || true)"
  case "$magic" in
    BRIDGEHOP-BACKUP-1*)
      get_backup_pass
      local tmp salt mac_stored mac_actual
      tmp="$(mktemp -d)"; chmod 700 "$tmp"
      head -n 3 "$file" >"$tmp/header"
      salt="$(sed -n 's/^salt=//p' "$tmp/header" | head -n1)"
      mac_stored="$(head -n 4 "$file" | sed -n 's/^mac=//p' | head -n1)"
      tail -n +5 "$file" >"$tmp/cipher"
      mac_key_file "$salt" "$tmp/mackey" || { rm -rf "$tmp"; return 1; }
      mac_actual="$(hmac_sha256_hex "$tmp/mackey" "$tmp/header" "$tmp/cipher")"
      if [ -z "$mac_stored" ] || [ "$mac_actual" != "$mac_stored" ]; then
        rm -rf "$tmp"
        err "backup authentication FAILED (HMAC mismatch): file is corrupt, tampered, or passphrase is wrong"
        return 1
      fi
      openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -S "$salt" \
        -pass env:BACKUP_PASS -in "$tmp/cipher" -out "$out" 2>/dev/null \
        || { rm -rf "$tmp"; return 1; }
      rm -rf "$tmp" ;;
    age-encryption.org*)
      have age || die "$EX_TOOL" "this backup needs 'age' to restore"
      age -d -o "$out" "$file" || return 1 ;;
    Salted__*)
      warn "legacy AES-CBC backup: unauthenticated format (V6) — restoring, then re-backup in the new format"
      get_backup_pass
      openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASS \
          -in "$file" -out "$out" 2>/dev/null \
        || openssl enc -d -aes-256-cbc -pass env:BACKUP_PASS \
             -in "$file" -out "$out" 2>/dev/null \
        || openssl enc -d -aes-256-cbc -md md5 -pass env:BACKUP_PASS \
             -in "$file" -out "$out" 2>/dev/null \
        || return 1 ;;
    *) err "unrecognised backup format: $file"; return 1 ;;
  esac
}
stage_key_payload() { # stage_key_payload DIR — key + password + alias + manifest
  local dir="$1"
  mkdir -p "$dir"; chmod 700 "$dir"
  cp "$KEYSTORE" "$dir/bridgehop-release.p12"
  cp "$KEY_PASS_FILE" "$dir/keystore-password"
  printf '%s' "$(key_alias)" >"$dir/key-alias"
  printf '%s\n' "$(phone_cert)" >"$dir/cert-sha256.txt"
  ( cd "$dir" && sha256sum bridgehop-release.p12 keystore-password key-alias \
      cert-sha256.txt >manifest.sha256 )
  chmod 600 "$dir"/*
}
verify_payload_dir() { # manifest + cert actually opens
  local dir="$1"
  if [ -f "$dir/manifest.sha256" ]; then
    ( cd "$dir" && sha256sum -c manifest.sha256 >/dev/null 2>&1 ) || return 1
  fi
  local alias="bridgehop" pass="" cert=""
  [ -f "$dir/key-alias" ] && alias="$(cat "$dir/key-alias")"
  [ -f "$dir/keystore-password" ] && pass="$(cat "$dir/keystore-password")"
  [ -n "$pass" ] || return 1
  cert="$(keystore_cert "$dir/bridgehop-release.p12" "$alias" "$pass")" || return 1
  [ -n "$cert" ]
}
create_backup() {
  local phone; phone="$(phone_cert)"
  [ -n "$phone" ] || die "$EX_KEY" "no local key to back up"
  if [ "$(state_get backup_cert)" = "$phone" ] \
     && [ -f "$(state_get backup_file)" ] && [ "$OPT_REUPLOAD" != 1 ]; then
    msg "backup: already done for this key ($(state_get backup_file))"
    return 0
  fi
  ensure_dirs
  local tmp payload tarball out fmt
  tmp="$(mktemp -d)"; chmod 700 "$tmp"; payload="$tmp/payload"
  stage_key_payload "$payload"
  tarball="$tmp/key-backup.tar.gz"
  tar -czf "$tarball" -C "$tmp" payload
  out="$BACKUP_DIR/bridgehop-key-backup-$(stamp).bhbak"
  # Ask for the passphrase in THIS shell (once), unless age will prompt.
  if ! { have age && [ -z "${BACKUP_PASS:-}" ] && is_tty; }; then
    get_backup_pass confirm
  fi
  fmt="$(backup_encrypt "$tarball" "$out")"
  # Test-restore before counting the backup as done.
  local rt="$tmp/restore.tar.gz" rdir="$tmp/restored"; mkdir -p "$rdir"
  backup_decrypt "$out" "$rt" \
    || { rm -rf "$tmp"; die "$EX_KEY" "backup test-restore decryption failed; backup NOT counted as done"; }
  tar -xzf "$rt" -C "$rdir" 2>/dev/null \
    || { rm -rf "$tmp"; die "$EX_KEY" "backup test-restore extraction failed"; }
  verify_payload_dir "$rdir/payload" \
    || { rm -rf "$tmp"; die "$EX_KEY" "backup test-restore verification failed (manifest/cert)"; }
  rm -rf "$tmp"
  state_set backup_file "$out"; state_set backup_format "$fmt"
  state_set backup_cert "$phone"; state_set step backup-done
  msg "backup: $out ($fmt, test-restore verified)"
  if [ -d "$HOME/storage/shared/Download" ]; then
    cp "$out" "$HOME/storage/shared/Download/" 2>/dev/null \
      && msg "backup: copy placed in shared Download folder — move it somewhere safe, it is your only key copy" \
      || true
  else
    warn "backup exists only inside Termux; copy $out off the phone"
  fi
}
install_payload() { # install_payload DIR — honour key-change rules
  local dir="$1" ks="" pass="" alias="bridgehop" cert="" phone=""
  ks="$(find "$dir" -maxdepth 2 \( -name '*.p12' -o -name '*.jks' -o -name '*.keystore' \) | head -n1)"
  [ -n "$ks" ] || die "$EX_KEY" "no keystore (.p12/.jks) found in the restored payload"
  [ -f "$dir/key-alias" ] && alias="$(cat "$dir/key-alias")"
  [ -f "$dir/keystore-password" ] && pass="$(cat "$dir/keystore-password")"
  if [ -z "$pass" ]; then
    pass="${BRIDGEHOP_IMPORT_PASSWORD:-}"
    if [ -z "$pass" ]; then
      prompt_hidden pass "Keystore password for the imported key" \
        || die "$EX_TOOL" "imported keystore password unknown (set BRIDGEHOP_IMPORT_PASSWORD or use a terminal)"
    fi
    register_secret "$pass"
  fi
  cert="$(keystore_cert "$ks" "$alias" "$pass")" \
    || die "$EX_KEY" "imported keystore does not open with the supplied password/alias"
  phone="$(phone_cert)"
  if [ -n "$phone" ] && [ "$phone" != "$cert" ] && [ "$OPT_KEY_CHANGE" != 1 ]; then
    die "$EX_KEY" "this would replace signer ${phone:0:16}… with ${cert:0:16}…; needs --i-understand-key-change (--yes does not imply it)"
  fi
  ensure_dirs
  if [ -n "$phone" ] && [ "$phone" != "$cert" ]; then archive_old_key; fi
  cp "$ks" "$KEYSTORE"; chmod 600 "$KEYSTORE"
  printf '%s' "$pass" >"$KEY_PASS_FILE"; chmod 600 "$KEY_PASS_FILE"
  printf '%s' "$alias" >"$KEY_ALIAS_FILE"; chmod 600 "$KEY_ALIAS_FILE"
  state_set key_alias "$alias"; state_set cert_sha256 "$cert"
  state_set upload_pending 1; state_set backup_cert ""
  msg "key installed: cert ${cert:0:16}… (alias $alias)"
}
restore_backup_file() { # restore_backup_file FILE
  local file="$1" tmp out dir
  [ -f "$file" ] || die "$EX_USAGE" "backup file not found: $file"
  require_tools openssl tar
  tmp="$(mktemp -d)"; chmod 700 "$tmp"; out="$tmp/decrypted"; dir="$tmp/extract"
  mkdir -p "$dir"
  # A raw keystore import skips decryption.
  case "$file" in
    *.p12|*.jks|*.keystore)
      cp "$file" "$dir/imported.p12"; install_payload "$dir"; rm -rf "$tmp"; return 0 ;;
  esac
  backup_decrypt "$file" "$out" \
    || { rm -rf "$tmp"; die "$EX_KEY" "backup decryption/authentication failed; nothing installed"; }
  if tar -tzf "$out" >/dev/null 2>&1; then
    tar -xzf "$out" -C "$dir" || { rm -rf "$tmp"; die "$EX_KEY" "backup extraction failed"; }
    local payload="$dir"
    [ -d "$dir/payload" ] && payload="$dir/payload"
    if [ -f "$payload/manifest.sha256" ]; then
      ( cd "$payload" && sha256sum -c manifest.sha256 >/dev/null 2>&1 ) \
        || { rm -rf "$tmp"; die "$EX_KEY" "backup manifest verification failed; nothing installed"; }
    fi
    install_payload "$payload"
  else
    # Decrypted blob is a bare keystore.
    cp "$out" "$dir/imported.p12"; install_payload "$dir"
  fi
  rm -rf "$tmp"
  state_set step key-restored
}

# --------------------------------------------------------------- APK verify
VERIFY_SIGNER="" VERIFY_VCODE="" VERIFY_ALIGNMENT=""
verify_fail() { err "VERIFY FAIL: $*"; return 1; }
# verify_apk FILE REQUIRE_IDENTITY MIN_VERSION_CODE
# V1: signer must equal phone key AND ANDROID_CERT_SHA256 — any disagreement
# fails (never warn-only). V6: exactly one signer.
verify_apk() {
  local file="$1" require_id="${2:-0}" min_vcode="${3:-}" re=""
  VERIFY_SIGNER="" VERIFY_VCODE="" VERIFY_ALIGNMENT="UNVERIFIED"
  [ -f "$file" ] || { verify_fail "APK not found: $file"; return 1; }
  require_tools apksigner aapt unzip
  local signers="" count=0 dn=""
  signers="$(apk_signers "$file")" \
    || { verify_fail "apksigner rejected the APK (invalid/absent signature)"; return 1; }
  [ -n "$signers" ] || { verify_fail "apksigner reported no signer"; return 1; }
  count="$(printf '%s\n' "$signers" | grep -c .)"
  [ "$count" = 1 ] \
    || { verify_fail "expected EXACTLY ONE signer, found $count (V6)"; return 1; }
  VERIFY_SIGNER="$signers"
  dn="$(apk_signer_dn "$file")"
  case "$dn" in *"Android Debug"*)
    verify_fail "APK is debug-signed (DN: $dn)"; return 1 ;; esac
  # V1 identity agreement.
  local phone="" varcert="" expect="" checked=0
  phone="$(phone_cert)"
  [ -n "${BRIDGEHOP_EXPECT_CERT:-}" ] && expect="$(norm_cert "$BRIDGEHOP_EXPECT_CERT")"
  if [ "${BRIDGEHOP_OFFLINE_VERIFY:-0}" != 1 ] && have gh; then
    resolve_repo; varcert="$(variable_cert)"
  fi
  local pair label value
  for pair in "phone-key:$phone" "ANDROID_CERT_SHA256:$varcert" "expected:$expect"; do
    label="${pair%%:*}"; value="${pair#*:}"
    [ -n "$value" ] || continue
    checked=1
    [ "$value" = "$VERIFY_SIGNER" ] \
      || { verify_fail "signer ${VERIFY_SIGNER:0:16}… != $label ${value:0:16}… (V1)"; return 1; }
  done
  if [ "$require_id" = 1 ]; then
    [ -n "$phone" ] || { verify_fail "no phone key to compare signer against (V1)"; return 1; }
    [ -n "$varcert" ] || { verify_fail "ANDROID_CERT_SHA256 variable missing/unreadable (V1)"; return 1; }
  elif [ "$checked" = 0 ]; then
    warn "signer identity UNVERIFIED (no phone key, variable, or expected cert available)"
  fi
  # Package / version / debuggable via aapt.
  local badging="" pkg="" vname=""
  badging="$(aapt dump badging "$file" 2>/dev/null)" \
    || { verify_fail "aapt could not read the APK"; return 1; }
  pkg="$(printf '%s\n' "$badging" | sed -n "s/^package: name='\([^']*\)'.*/\1/p" | head -n1)"
  VERIFY_VCODE="$(printf '%s\n' "$badging" | sed -n "s/^package:.*versionCode='\([0-9]*\)'.*/\1/p" | head -n1)"
  vname="$(printf '%s\n' "$badging" | sed -n "s/^package:.*versionName='\([^']*\)'.*/\1/p" | head -n1)"
  local want_pkg="${BRIDGEHOP_PACKAGE:-$EXPECTED_PACKAGE_DEFAULT}"
  [ "$pkg" = "$want_pkg" ] \
    || { verify_fail "package '$pkg' != expected '$want_pkg'"; return 1; }
  if grep -q '^application-debuggable' <<<"$badging"; then
    verify_fail "APK is debuggable (application-debuggable)"; return 1
  fi
  local xmltree="" debuggable_lines=""
  xmltree="$(aapt dump xmltree "$file" AndroidManifest.xml 2>/dev/null || true)"
  debuggable_lines="$(grep -i 'debuggable' <<<"$xmltree" || true)"
  if grep -Eq 'true|0xffffffff' <<<"$debuggable_lines"; then
    verify_fail "APK manifest sets android:debuggable=true"; return 1
  fi
  if [ -n "$min_vcode" ] && [ -n "$VERIFY_VCODE" ]; then
    [ "$VERIFY_VCODE" -gt "$min_vcode" ] \
      || { verify_fail "versionCode $VERIFY_VCODE does not exceed published $min_vcode"; return 1; }
  fi
  # ABIs.
  local listing=""
  listing="$(unzip -l "$file" 2>/dev/null)" \
    || { verify_fail "APK is not a readable zip"; return 1; }
  grep -Eq 'lib/arm64-v8a/[^ ]+\.so' <<<"$listing" \
    || { verify_fail "missing arm64-v8a native libraries"; return 1; }
  grep -Eq 'lib/armeabi-v7a/[^ ]+\.so' <<<"$listing" \
    || { verify_fail "missing armeabi-v7a native libraries"; return 1; }
  # 16 KB alignment: zipalign if present, else ELF LOAD alignment, else
  # honestly UNVERIFIED (blocks --publish unless --force).
  if have zipalign; then
    if zipalign -c -P 16 -v 4 "$file" >/dev/null 2>&1; then
      VERIFY_ALIGNMENT="VERIFIED (zipalign -P 16)"
    else
      verify_fail "16 KB alignment check failed (zipalign -c -P 16)"; return 1
    fi
  elif re="$(readelf_cmd)"; then
    local tmp lib align bad=0 seen=0
    tmp="$(mktemp -d)"
    unzip -o -q "$file" 'lib/*/*.so' -d "$tmp" 2>/dev/null || true
    while IFS= read -r lib; do
      [ -n "$lib" ] || continue
      local aligns=""
      aligns="$("$re" -lW "$lib" 2>/dev/null | awk '$1=="LOAD"{print $NF}')" || true
      [ -n "$aligns" ] || continue
      seen=1
      for align in $aligns; do
        [ $((align)) -ge 16384 ] 2>/dev/null || bad=1
      done
    done <<EOF_LIBS
$(find "$tmp" -name '*.so' 2>/dev/null)
EOF_LIBS
    rm -rf "$tmp"
    if [ "$seen" = 1 ] && [ "$bad" = 0 ]; then
      VERIFY_ALIGNMENT="VERIFIED (ELF LOAD alignment >= 16 KB via $re)"
    elif [ "$seen" = 1 ]; then
      verify_fail "ELF LOAD alignment below 16 KB"; return 1
    else
      warn "16 KB alignment UNVERIFIED (no zipalign; $re could not parse native libs)"
    fi
  else
    warn "16 KB alignment UNVERIFIED (neither zipalign nor readelf/llvm-readelf available; fix: pkg install -y llvm)"
  fi
  msg "verify: OK package=$pkg versionName=$vname versionCode=$VERIFY_VCODE signer=${VERIFY_SIGNER:0:16}… alignment=$VERIFY_ALIGNMENT"
  return 0
}
verify_checksums() { # verify_checksums DIR APK_BASENAME — SHA256SUMS must list+match APK
  local dir="$1" apk="$2" sums=""
  sums="$(find "$dir" -maxdepth 2 -name 'SHA256SUMS*' | head -n1)"
  [ -n "$sums" ] || { verify_fail "SHA256SUMS asset missing"; return 1; }
  local line="" want="" got=""
  line="$(grep -E "[[:space:]][*]?([^[:space:]]*/)?$apk\$" "$sums" | head -n1 || true)"
  [ -n "$line" ] || { verify_fail "SHA256SUMS does not list $apk"; return 1; }
  want="$(printf '%s' "$line" | awk '{print $1}' | tr 'A-F' 'a-f')"
  got="$(sha256_of "$dir/$apk")"
  [ "$want" = "$got" ] \
    || { verify_fail "SHA256SUMS mismatch for $apk"; return 1; }
  msg "verify: SHA256SUMS matches $apk"
}
verify_attestation() { # verify_attestation FILE SHA — provenance bound to commit
  local file="$1" sha="$2"
  if [ -n "$sha" ]; then
    gh attestation verify "$file" --repo "$REPO" --source-digest "$sha" \
      --signer-workflow "$REPO/.github/workflows/release.yml" >/dev/null 2>&1
  else
    gh attestation verify "$file" --repo "$REPO" \
      --signer-workflow "$REPO/.github/workflows/release.yml" >/dev/null 2>&1
  fi
}

# ------------------------------------------------------------ build/deploy
derive_version() {
  [ -n "$VERSION" ] && return 0
  if [ -n "$(state_get version)" ] && [ -n "$(state_get run_id)" ]; then
    VERSION="$(state_get version)"; msg "version: resuming $VERSION from state"; return 0
  fi
  local latest=""
  latest="$(gh_json '[.[] | select(.isDraft == false)][0].tagName // empty' \
             release list --repo "$REPO" --limit 30 --json tagName,isDraft 2>/dev/null || true)"
  if grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$latest"; then
    local rest="${latest#v}" major minor patch
    major="${rest%%.*}"; rest="${rest#*.}"; minor="${rest%%.*}"; patch="${rest#*.}"
    VERSION="v$major.$minor.$((patch + 1))"
  else
    VERSION="v0.1.0"
  fi
  msg "version: derived $VERSION (override with --version)"
}
release_state() { # prints draft|published|absent
  local draft=""
  draft="$(gh_json '.isDraft' release view "$1" --repo "$REPO" --json isDraft 2>/dev/null)" \
    || { printf 'absent'; return 0; }
  if [ "$draft" = "true" ]; then printf 'draft'; else printf 'published'; fi
}
default_ref_and_sha() { # sets BUILD_REF BUILD_SHA
  BUILD_REF="$(gh_json '.defaultBranchRef.name' repo view "$REPO" \
                --json defaultBranchRef)" \
    || die "$EX_CI" "could not read default branch of $REPO"
  BUILD_SHA="$(gh api "repos/$REPO/commits/$BUILD_REF" --jq '.sha')" \
    || die "$EX_CI" "could not resolve HEAD of $BUILD_REF"
  grep -Eq '^[0-9a-f]{40}$' <<<"$BUILD_SHA" \
    || die "$EX_CI" "unexpected commit SHA from GitHub: $BUILD_SHA"
  msg "build: $REPO@$BUILD_REF ${BUILD_SHA:0:12}… -> $VERSION"
}
check_commit_green() {
  local failed="" combined=""
  failed="$(gh api "repos/$REPO/commits/$BUILD_SHA/check-runs" \
    --jq '[.check_runs[] | select(.conclusion == "failure" or .conclusion == "timed_out" or .conclusion == "cancelled")] | length' 2>/dev/null || echo unknown)"
  combined="$(gh api "repos/$REPO/commits/$BUILD_SHA/status" --jq '.state' 2>/dev/null || echo unknown)"
  if [ "$failed" = "unknown" ] && [ "$combined" = "unknown" ]; then
    [ "$OPT_FORCE" = 1 ] && { warn "commit checks UNVERIFIED; proceeding (--force)"; return 0; }
    die "$EX_CI" "could not read commit checks for ${BUILD_SHA:0:12}…; refusing to build unverified (use --force to override)"
  fi
  if { [ "$failed" != "0" ] && [ "$failed" != "unknown" ]; } || [ "$combined" = "failure" ]; then
    [ "$OPT_FORCE" = 1 ] && { warn "commit checks are FAILING; proceeding (--force)"; return 0; }
    die "$EX_CI" "commit ${BUILD_SHA:0:12}… has failing checks; refusing to build it (fix CI or use --force)"
  fi
  msg "build: commit checks not failing (failed=$failed combined=$combined)"
}
find_our_run() { # echoes run id matching recorded dispatch binding (V3)
  local since="" filter=""
  since="$(date -u -d "@$(( $(state_get dispatch_epoch) - 120 ))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo 1970-01-01T00:00:00Z)"
  filter="[.[] | select(.headSha == \"$(state_get run_sha)\"
            and .headBranch == \"$(state_get run_ref)\"
            and .event == \"$(state_get run_event)\"
            and .createdAt >= \"$since\")] | sort_by(.createdAt) | last | .databaseId // empty"
  gh_json "$filter" run list --repo "$REPO" --workflow release.yml --limit 20 \
    --json databaseId,headSha,headBranch,event,status,createdAt,workflowName 2>/dev/null || true
}
dispatch_build() {
  # Resume: a recorded run for this version+SHA is ours; keep following it.
  if [ -n "$(state_get run_id)" ] && [ "$(state_get version)" = "$VERSION" ] \
     && [ "$(state_get run_sha)" = "$BUILD_SHA" ]; then
    msg "build: resuming recorded run $(state_get run_id) for $VERSION"
    return 0
  fi
  # V3: never adopt an active run we did not dispatch — its inputs cannot be
  # verified from the API, and a mismatched SHA/ref is a different build.
  local active=""
  active="$(gh_json '[.[] | select(.status != "completed")] | length' \
             run list --repo "$REPO" --workflow release.yml --limit 10 \
             --json databaseId,headSha,headBranch,event,status 2>/dev/null || echo 0)"
  [ "$active" = "0" ] || warn "build: $active other release run(s) active; not adopting them (V3) — dispatching our own bound run"
  # Record the binding BEFORE dispatching, so an interrupted run can resume
  # by searching for exactly this SHA/ref/event/time window.
  state_set version "$VERSION"; state_set run_sha "$BUILD_SHA"
  state_set run_id ""; state_set rerun_count 0
  state_set dispatch_epoch "$(now_epoch)"
  if [ "$OPT_TAG" = 1 ]; then
    state_set run_ref "$VERSION"; state_set run_event push
    local existing=""
    existing="$(gh api "repos/$REPO/git/ref/tags/$VERSION" --jq '.object.sha' 2>/dev/null || true)"
    if [ -n "$existing" ] && [ "$existing" != "$BUILD_SHA" ]; then
      die "$EX_CI" "tag $VERSION already exists at ${existing:0:12}…, not ${BUILD_SHA:0:12}…; refusing to move it"
    fi
    if [ -z "$existing" ]; then
      gh api "repos/$REPO/git/refs" -f "ref=refs/tags/$VERSION" -f "sha=$BUILD_SHA" >/dev/null \
        || die "$EX_CI" "could not create tag $VERSION"
      msg "build: pushed tag $VERSION"
    fi
  else
    state_set run_ref "$BUILD_REF"; state_set run_event workflow_dispatch
    local out=""
    if ! out="$(gh workflow run release.yml --repo "$REPO" --ref "$BUILD_REF" \
                 -f "version=$VERSION" 2>&1)"; then
      case "$out" in *disabled*|*Disabled*)
        warn "release workflow is disabled; enabling it (safe auto-fix)"
        gh workflow enable release.yml --repo "$REPO" >/dev/null 2>&1 || true
        gh workflow run release.yml --repo "$REPO" --ref "$BUILD_REF" \
          -f "version=$VERSION" >/dev/null \
          || die "$EX_CI" "workflow_dispatch failed after enabling: $(redact "$out")" ;;
        *) die "$EX_CI" "workflow_dispatch failed: $(redact "$out")" ;;
      esac
    fi
    msg "build: dispatched release.yml (version=$VERSION, ref=$BUILD_REF)"
  fi
  state_set step dispatched
  # Find the run we just created, bound by SHA+ref+event+time (V3).
  local waited=0 id=""
  while [ "$waited" -lt "${BRIDGEHOP_DISPATCH_WAIT:-120}" ]; do
    id="$(find_our_run)"
    [ -n "$id" ] && break
    sleep "${POLL_SECS:-15}"; waited=$((waited + POLL_SECS + 1))
  done
  [ -n "$id" ] || die "$EX_CI" "dispatched build not found as a run bound to ${BUILD_SHA:0:12}…/$BUILD_REF; state kept for resume"
  state_set run_id "$id"
  msg "build: run $id bound to SHA ${BUILD_SHA:0:12}… ref $(state_get run_ref) version $VERSION"
}
DIAG_CAUSE="unknown"
diagnose_and_fix_request() { # sets DIAG_CAUSE; writes fix-request-<run>.md
  local run_id="$1" logfile="$2" cause="unknown" req=""
  if grep -Eqi 'lost communication|runner.*(lost|shutdown)|502|503|gateway|timed out|connection reset|network.*unreachable|rate limit' "$logfile"; then
    cause="transient infrastructure/network failure"
  elif grep -Eqi 'ANDROID_KEYSTORE|ANDROID_CERT_SHA256' "$logfile" \
       && grep -Eqi 'missing|empty|not set|no such' "$logfile"; then
    cause="signing secret missing/empty in GitHub"
  elif grep -Eqi 'workflow.*disabled|disabled.*workflow' "$logfile"; then
    cause="release workflow disabled"
  elif grep -Eqi 'signer|certificate|keystore|apksigner' "$logfile"; then
    cause="signing verification failure in CI"
  fi
  req="$BH_HOME/fix-request-$run_id.md"
  {
    printf '# BridgeHop CI fix request — run %s\n\n' "$run_id"
    printf -- '- repo: %s\n- version: %s\n- commit: %s\n- ref: %s\n' \
      "$REPO" "$VERSION" "$(state_get run_sha)" "$(state_get run_ref)"
    printf -- '- suspected cause: %s\n\n## Redacted failed-log excerpt\n\n```\n' "$cause"
    tail -n 80 "$logfile" | while IFS= read -r line; do redact "$line"; printf '\n'; done
    printf '```\n\nGenerated by bridgehop-termux.sh. No secrets are included.\n'
  } >"$req"
  chmod 600 "$req"
  msg "self-healing: suspected cause: $cause"
  msg "self-healing: wrote $req"
  if [ "$OPT_OPEN_ISSUE" = 1 ]; then
    gh issue create --repo "$REPO" \
      --title "BridgeHop CI failure: run $run_id ($VERSION)" \
      --body-file "$req" || warn "could not open issue from $req"
  fi
  DIAG_CAUSE="$cause"
}
watch_run() { # watch_run ID — live job/step names, transient re-runs <= 2
  local run_id="$1" tmp json status conclusion last_progress=""
  tmp="$(mktemp -d)"
  while :; do
    json="$tmp/run.json"
    gh run view "$run_id" --repo "$REPO" \
      --json status,conclusion,headSha,headBranch,event,workflowName,url,jobs \
      >"$json" 2>/dev/null \
      || { rm -rf "$tmp"; die "$EX_CI" "could not read run $run_id"; }
    # V3 binding, checked on every poll.
    local sha ref event
    sha="$(jq -r '.headSha' "$json")"; ref="$(jq -r '.headBranch' "$json")"
    event="$(jq -r '.event' "$json")"
    if [ -n "$(state_get run_sha)" ] && [ "$sha" != "$(state_get run_sha)" ]; then
      rm -rf "$tmp"; die "$EX_CI" "run $run_id headSha ${sha:0:12}… != recorded $(state_get run_sha | cut -c1-12)…; not following a mismatched run (V3)"
    fi
    if [ -n "$(state_get run_ref)" ] && [ "$ref" != "$(state_get run_ref)" ]; then
      rm -rf "$tmp"; die "$EX_CI" "run $run_id ref $ref != recorded $(state_get run_ref); not following (V3)"
    fi
    if [ -n "$(state_get run_event)" ] && [ "$event" != "$(state_get run_event)" ]; then
      rm -rf "$tmp"; die "$EX_CI" "run $run_id event $event != recorded $(state_get run_event); not following (V3)"
    fi
    local progress=""
    progress="$(jq -r '(.jobs[]? | "  job \(.name): \(.status)\(if .conclusion then " (\(.conclusion))" else "" end)"),
                        (.jobs[]?.steps[]? | select(.status == "in_progress") | "    step: \(.name)")' \
                 "$json" 2>/dev/null || true)"
    if [ "$progress" != "$last_progress" ]; then
      msg "run $run_id: $(jq -r '.status' "$json") $(jq -r '.url // ""' "$json")"
      printf '%s\n' "$progress"
      [ -n "$LOG_FILE" ] && printf '%s\n' "$progress" >>"$LOG_FILE"
      last_progress="$progress"
    fi
    status="$(jq -r '.status' "$json")"
    conclusion="$(jq -r '.conclusion // ""' "$json")"
    if [ "$status" = "completed" ]; then
      if [ "$conclusion" = "success" ]; then
        rm -rf "$tmp"; state_set step build-succeeded
        msg "run $run_id: success"; return 0
      fi
      # Failure: redacted log, diagnosis, safe auto-fixes only.
      local faillog="$LOG_DIR/run-$run_id-failed.log"
      gh run view "$run_id" --repo "$REPO" --log-failed >"$tmp/raw.log" 2>/dev/null || true
      : >"$faillog"; chmod 600 "$faillog"
      while IFS= read -r line; do redact "$line" >>"$faillog"; printf '\n' >>"$faillog"; done <"$tmp/raw.log"
      local cause="" reruns=0
      diagnose_and_fix_request "$run_id" "$faillog"; cause="$DIAG_CAUSE"
      reruns="$(state_get rerun_count)"; reruns="${reruns:-0}"
      local can_rerun=0
      case "$cause" in transient*) can_rerun=1 ;; esac
      if [ "$cause" = "signing secret missing/empty in GitHub" ] \
         && [ "$(state_get autofix_done)" != "secrets" ] && [ -n "$(phone_cert)" ]; then
        warn "auto-fix: re-uploading signing secrets from the phone key, then re-running failed jobs"
        upload_secrets; state_set autofix_done secrets; can_rerun=1
      fi
      if [ "$can_rerun" = 1 ] && [ "$reruns" -lt 2 ]; then
        state_set rerun_count $((reruns + 1))
        msg "self-healing: re-running failed jobs (attempt $((reruns + 1))/2)"
        gh run rerun "$run_id" --repo "$REPO" --failed >/dev/null 2>&1 \
          || { rm -rf "$tmp"; die "$EX_CI" "gh run rerun failed for run $run_id"; }
        last_progress=""; sleep "${POLL_SECS:-15}"; continue
      fi
      rm -rf "$tmp"
      die "$EX_CI" "run $run_id failed ($conclusion): $cause — see fix-request-$run_id.md"
    fi
    sleep "${POLL_SECS:-15}"
  done
}

VERIFIED_APK_PATH=""
download_and_verify() { # V4: assets bound to this run + SHA + version only
  local run_id sha; run_id="$(state_get run_id)"; sha="$(state_get run_sha)"
  local dir="$DL_DIR/$VERSION-run$run_id" flat=""
  rm -rf "$dir"; mkdir -p "$dir"; flat="$dir/flat"; mkdir -p "$flat"
  local apk="" sums=""
  # Preferred binding: artifacts of exactly this run.
  if gh run download "$run_id" --repo "$REPO" --dir "$dir/artifacts" >/dev/null 2>&1; then
    apk="$(find "$dir/artifacts" -name '*.apk' | head -n1 || true)"
    sums="$(find "$dir/artifacts" -name 'SHA256SUMS*' | head -n1 || true)"
    [ -n "$apk" ] && msg "download: using artifacts bound to run $run_id (V4)"
  fi
  if [ -z "$apk" ]; then
    # Fallback binding: release assets whose names contain this version,
    # then SHA256SUMS + attestation(source-digest=SHA) bind them to the run.
    local names="" apk_name="" sums_name=""
    names="$(gh_json '.assets[].name' release view "$VERSION" --repo "$REPO" \
              --json assets 2>/dev/null || true)"
    apk_name="$(printf '%s\n' "$names" | grep -E "\.apk$" | grep -F "${VERSION#v}" | head -n1 || true)"
    sums_name="$(printf '%s\n' "$names" | grep -E '^SHA256SUMS' | head -n1 || true)"
    if [ -z "$apk_name" ]; then
      die "$EX_VERIFY" "no APK asset bound to $VERSION (run artifacts empty; release assets must contain the version) (V4)"
    fi
    gh release download "$VERSION" --repo "$REPO" --pattern "$apk_name" \
      --dir "$flat" >/dev/null 2>&1 \
      || die "$EX_VERIFY" "could not download $apk_name from release $VERSION"
    apk="$flat/$apk_name"
    if [ -n "$sums_name" ]; then
      gh release download "$VERSION" --repo "$REPO" --pattern "$sums_name" \
        --dir "$flat" >/dev/null 2>&1 || true
      sums="$flat/$sums_name"
    fi
    msg "download: using release assets for $VERSION (name-bound, V4)"
  else
    cp "$apk" "$flat/"; apk="$flat/$(basename "$apk")"
    if [ -n "$sums" ]; then cp "$sums" "$flat/"; sums="$flat/$(basename "$sums")"; fi
  fi
  case "$(basename "$apk")" in *"${VERSION#v}"*) : ;;
    *) die "$EX_VERIFY" "APK asset $(basename "$apk") does not contain version $VERSION; refusing unbound asset (V4)" ;;
  esac
  verify_checksums "$flat" "$(basename "$apk")" \
    || die "$EX_VERIFY" "checksum verification failed for $(basename "$apk")"
  local min_vcode; min_vcode="$(state_get published_version_code)"
  [ "$PUBLISHED_TAG_FOUND" = "$VERSION" ] && min_vcode=""
  verify_apk "$apk" 1 "$min_vcode" \
    || die "$EX_VERIFY" "APK verification failed; not publishing anything"
  if [ "${BRIDGEHOP_REQUIRE_ATTESTATION:-1}" = 1 ]; then
    verify_attestation "$apk" "$sha" \
      || die "$EX_VERIFY" "attestation verification failed for $(basename "$apk") against commit ${sha:0:12}… (set BRIDGEHOP_REQUIRE_ATTESTATION=0 only if the workflow emits none yet)"
    msg "verify: attestation bound to commit ${sha:0:12}…"
  else
    warn "attestation UNVERIFIED (BRIDGEHOP_REQUIRE_ATTESTATION=0)"
  fi
  if [ "$OPT_PUBLISH" = 1 ] && [ "$VERIFY_ALIGNMENT" = "UNVERIFIED" ] \
     && [ "$OPT_FORCE" != 1 ]; then
    die "$EX_VERIFY" "16 KB alignment UNVERIFIED; refusing to publish (install zipalign/binutils, or --force)"
  fi
  VERIFIED_APK_PATH="$apk"
  state_set verified_apk "$apk"
  state_set verified_sha256 "$(sha256_of "$apk")"
  state_set step verified
}
publish_release() {
  if [ "$OPT_PUBLISH" != 1 ]; then
    msg "publish: draft $VERSION left unpublished (re-run with --publish after review)"
    msg "install: verified APK at $VERIFIED_APK_PATH — tap Install in your file manager, or: termux-open \"$VERIFIED_APK_PATH\""
    return 0
  fi
  local st; st="$(release_state "$VERSION")"
  if [ "$st" = "published" ]; then
    # V2: never overwrite a published release. No flag overrides this —
    # not --yes, not --force. The only success path is idempotent resume
    # of OUR OWN recorded publish with byte-identical assets.
    if [ "$(state_get published_tag)" = "$VERSION" ] \
       && [ -n "$(state_get published_sha256)" ]; then
      msg "publish: $VERSION already published by this autopilot; re-verifying public asset"
      redownload_and_reverify
      return 0
    fi
    die "$EX_PUBLISHED" "release $VERSION is already PUBLISHED; refusing to overwrite its assets (V2). Bump --version."
  fi
  [ "$st" = "draft" ] \
    || die "$EX_CI" "no draft release $VERSION to publish (workflow may not have created one)"
  # All expected assets present in the draft before publishing.
  local names=""
  names="$(gh_json '.assets[].name' release view "$VERSION" --repo "$REPO" --json assets)"
  local apk_names=""
  apk_names="$(grep -E '\.apk$' <<<"$names" || true)"
  grep -qF "${VERSION#v}" <<<"$apk_names" \
    || die "$EX_VERIFY" "draft $VERSION lacks a version-bound APK asset; not publishing"
  grep -qE '^SHA256SUMS' <<<"$names" \
    || die "$EX_VERIFY" "draft $VERSION lacks SHA256SUMS; not publishing"
  gh release edit "$VERSION" --repo "$REPO" --draft=false >/dev/null \
    || die "$EX_CI" "publishing draft $VERSION failed"
  state_set published_tag "$VERSION"
  state_set published_sha256 "$(state_get verified_sha256)"
  state_set step published
  msg "publish: $VERSION is now public; re-downloading public asset to re-verify…"
  redownload_and_reverify
  notify "BridgeHop $VERSION published and re-verified"
}
redownload_and_reverify() {
  local dir="$DL_DIR/$VERSION-public" names="" apk_name="" sums_name=""
  rm -rf "$dir"; mkdir -p "$dir"
  names="$(gh_json '.assets[].name' release view "$VERSION" --repo "$REPO" --json assets)"
  apk_name="$(printf '%s\n' "$names" | grep -E '\.apk$' | grep -F "${VERSION#v}" | head -n1 || true)"
  sums_name="$(printf '%s\n' "$names" | grep -E '^SHA256SUMS' | head -n1 || true)"
  [ -n "$apk_name" ] || die "$EX_VERIFY" "public release $VERSION has no version-bound APK"
  gh release download "$VERSION" --repo "$REPO" --pattern "$apk_name" --dir "$dir" >/dev/null 2>&1 \
    || die "$EX_VERIFY" "could not re-download public $apk_name"
  if [ -n "$sums_name" ]; then
    gh release download "$VERSION" --repo "$REPO" --pattern "$sums_name" --dir "$dir" >/dev/null 2>&1 || true
    verify_checksums "$dir" "$apk_name" || die "$EX_VERIFY" "public SHA256SUMS mismatch"
  fi
  verify_apk "$dir/$apk_name" 1 "" \
    || die "$EX_VERIFY" "public APK failed re-verification"
  local pub_hash; pub_hash="$(sha256_of "$dir/$apk_name")"
  if [ -n "$(state_get verified_sha256)" ] \
     && [ "$pub_hash" != "$(state_get verified_sha256)" ]; then
    die "$EX_VERIFY" "public APK bytes differ from the verified draft APK"
  fi
  msg "publish: public asset re-verified byte-for-byte ($apk_name)"
}

# ------------------------------------------------------------- bridge tests
# Real isolated tor per bridge (S3) + real data over the circuit (S4).
# Nothing is uploaded. Unsupported transport != dead bridge.
SUPPORTED_TRANSPORTS=" vanilla "
normalize_bridge_line() {
  local s="$1"
  # Strip BOM / zero-width / bidi controls (UTF-8 byte sequences).
  s="$(printf '%s' "$s" | sed \
    -e $'s/\xef\xbb\xbf//g' -e $'s/\xe2\x80[\x8b-\x8f]//g' \
    -e $'s/\xe2\x80[\xaa-\xae]//g' -e $'s/\xe2\x81[\xa0\xa6-\xa9]//g' \
    -e $'s/\xd8\x9c//g' -e 's/\r//g' -e 's/\t/ /g' -e 's/`//g')"
  # Persian + Arabic-Indic digits -> ASCII; fullwidth punctuation.
  s="${s//۰/0}"; s="${s//۱/1}"; s="${s//۲/2}"; s="${s//۳/3}"; s="${s//۴/4}"
  s="${s//۵/5}"; s="${s//۶/6}"; s="${s//۷/7}"; s="${s//۸/8}"; s="${s//۹/9}"
  s="${s//٠/0}"; s="${s//١/1}"; s="${s//٢/2}"; s="${s//٣/3}"; s="${s//٤/4}"
  s="${s//٥/5}"; s="${s//٦/6}"; s="${s//٧/7}"; s="${s//٨/8}"; s="${s//٩/9}"
  s="${s//：/:}"; s="${s//＝/=}"
  s="$(printf '%s' "$s" | sed -E 's/^ +//; s/ +$//; s/ +/ /g; s/^[Bb]ridge //')"
  case "$s" in "meek_azure "*) s="meek_lite ${s#meek_azure }" ;; esac
  printf '%s' "$s"
}
# Sets B_TRANSPORT B_ENDPOINT; returns 1 if INVALID_CONFIG.
parse_bridge_line() {
  local line="$1" first="" second="" rest=""
  B_TRANSPORT="" B_ENDPOINT=""
  case "$line" in *'"'*|*"'"*|*';'*) return 1 ;; esac
  first="${line%% *}"; rest="${line#"$first"}"; rest="${rest# }"
  second="${rest%% *}"
  case "$first" in
    *:*|*']'*) B_TRANSPORT="vanilla"; B_ENDPOINT="$first" ;;
    [a-z][a-z0-9_]*) B_TRANSPORT="$first"; B_ENDPOINT="$second"; rest="${rest#"$second"}"; rest="${rest# }" ;;
    *) return 1 ;;
  esac
  local host="" port=""
  case "$B_ENDPOINT" in
    '['*']:'*) host="${B_ENDPOINT%%]*}]"; port="${B_ENDPOINT##*:}" ;;
    *:*) host="${B_ENDPOINT%:*}"; port="${B_ENDPOINT##*:}" ;;
    *) return 1 ;;
  esac
  [ -n "$host" ] || return 1
  case "$port" in ''|*[!0-9]*) return 1 ;; esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
  # Remaining tokens: fingerprint (40 hex) or key=value, nothing else.
  local tok
  for tok in $rest; do
    if grep -Eq '^[0-9A-Fa-f]{40}$' <<<"$tok"; then continue; fi
    case "$tok" in [A-Za-z0-9_-]*=*) continue ;; *) return 1 ;; esac
  done
  return 0
}
pt_binary() { # pluggable-transport binary name, or empty
  if have lyrebird; then printf 'lyrebird'
  elif have obfs4proxy; then printf 'obfs4proxy'; fi
}
detect_cmethods() {
  SUPPORTED_TRANSPORTS=" vanilla "
  if ! have lyrebird; then
    if have obfs4proxy; then
      SUPPORTED_TRANSPORTS=" vanilla obfs4 "
      msg "transports: obfs4proxy fallback offers:$SUPPORTED_TRANSPORTS (lyrebird absent; other PTs UNSUPPORTED — fix: pkg install -y lyrebird)"
    else
      warn "lyrebird/obfs4proxy not found; pluggable transports will be UNSUPPORTED (not dead). Fix: pkg install -y tor lyrebird"
    fi
    return 0
  fi
  local tmp out t
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  out="$(TOR_PT_MANAGED_TRANSPORT_VER=1 TOR_PT_STATE_LOCATION="$tmp" \
         TOR_PT_EXIT_ON_STDIN_CLOSE=1 \
         TOR_PT_CLIENT_TRANSPORTS="obfs4,meek_lite,webtunnel,snowflake,dnstt,conjure" \
         timeout 5 lyrebird </dev/null 2>/dev/null || true)"
  rm -rf "$tmp"
  for t in $(printf '%s\n' "$out" | sed -n 's/^CMETHOD \([a-z0-9_]*\) .*/\1/p'); do
    SUPPORTED_TRANSPORTS="$SUPPORTED_TRANSPORTS$t "
  done
  msg "transports: lyrebird CMETHOD offers:$SUPPORTED_TRANSPORTS"
}
pt_spacefree_path() {
  local bin p; bin="$(pt_binary)"; p="$(command -v "$bin")"
  case "$p" in *' '*)
    ensure_dirs; mkdir -p "$BH_HOME/bin"
    cp "$p" "$BH_HOME/bin/$bin"; chmod 700 "$BH_HOME/bin/$bin"
    printf '%s' "$BH_HOME/bin/$bin" ;;
    *) printf '%s' "$p" ;;
  esac
}
control_socks_port() { # control_socks_port DIR — via control port + cookie
  local dir="$1" cport="" cookie="" reply=""
  [ -f "$dir/control-port" ] || return 1
  cport="$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$dir/control-port" | head -n1)"
  local cookie_file="$dir/data/control_auth_cookie"   # tor keeps it in DataDirectory
  [ -f "$cookie_file" ] || cookie_file="$dir/control_auth_cookie"
  [ -n "$cport" ] && [ -f "$cookie_file" ] || return 1
  cookie="$(od -An -tx1 "$cookie_file" | tr -d ' \n')"
  reply="$( { exec 3<>"/dev/tcp/127.0.0.1/$cport" || exit 1
              printf 'AUTHENTICATE %s\r\nGETINFO net/listeners/socks\r\nQUIT\r\n' "$cookie" >&3
              timeout 5 cat <&3; } 2>/dev/null || true )"
  printf '%s' "$reply" | sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' | head -n1
}
R_VERDICT="" R_STAGE="" R_BOOT=0 R_BYTES=0
test_one_bridge() { # test_one_bridge LINE
  local line="$1" start; start="$(now_epoch)"
  R_VERDICT="FAILED" R_STAGE="S0" R_BOOT=0 R_BYTES=0
  if ! parse_bridge_line "$line"; then R_VERDICT="INVALID_CONFIG"; return 0; fi
  case "$SUPPORTED_TRANSPORTS" in *" $B_TRANSPORT "*) : ;;
    *) R_VERDICT="UNSUPPORTED"; R_STAGE="S0"; return 0 ;; esac
  have tor || { R_VERDICT="UNSUPPORTED"; warn "tor binary missing (UNSUPPORTED, not dead). Fix: pkg install -y tor lyrebird"; return 0; }
  local dir; dir="$(mktemp -d)"; chmod 700 "$dir"
  {
    printf 'DataDirectory %s/data\n' "$dir"
    printf 'SocksPort 127.0.0.1:auto\nControlPort 127.0.0.1:auto\n'
    printf 'ControlPortWriteToFile %s/control-port\n' "$dir"
    printf 'CookieAuthentication 1\nClientOnly 1\nUseBridges 1\n'
    printf 'SafeLogging 1\nAvoidDiskWrites 1\n'
    printf 'Log notice file %s/tor.log\n' "$dir"
    if [ "$B_TRANSPORT" != "vanilla" ]; then
      # Unquoted exec path (T4: a quoted ClientTransportPlugin path starts
      # nothing); path is guaranteed space-free by pt_spacefree_path.
      printf 'ClientTransportPlugin %s exec %s\n' \
        "$B_TRANSPORT" "$(pt_spacefree_path)"
    fi
    printf 'Bridge %s\n' "$line"
  } >"$dir/torrc"
  chmod 600 "$dir/torrc"; mkdir -p "$dir/data"; chmod 700 "$dir/data"
  tor -f "$dir/torrc" >/dev/null 2>&1 &
  local tor_pid=$! timeout_s=120 waited=0
  case "$B_TRANSPORT" in snowflake|meek_lite|dnstt) timeout_s=240 ;; esac
  timeout_s="${BRIDGEHOP_BOOTSTRAP_TIMEOUT:-$timeout_s}"
  R_STAGE="S3"
  while [ "$waited" -lt "$timeout_s" ]; do
    if [ -f "$dir/tor.log" ]; then
      R_BOOT="$(grep -o 'Bootstrapped [0-9]*%' "$dir/tor.log" | tail -n1 \
                 | grep -o '[0-9]*' || echo 0)"
      [ "${R_BOOT:-0}" = 100 ] && break
    fi
    kill -0 "$tor_pid" 2>/dev/null || break
    sleep "${BRIDGEHOP_BRIDGE_POLL:-1}"; waited=$((waited + 1))
  done
  if [ "${R_BOOT:-0}" != 100 ]; then
    kill "$tor_pid" 2>/dev/null || true; wait "$tor_pid" 2>/dev/null || true
    rm -rf "$dir"; R_VERDICT="FAILED"; return 0
  fi
  R_VERDICT="BOOTSTRAPPED"
  local socks=""
  socks="$(grep -o 'Socks listener[^0-9]*127\.0\.0\.1:[0-9]*' "$dir/tor.log" 2>/dev/null \
            | grep -o '[0-9]*$' | tail -n1 || true)"
  [ -n "$socks" ] || socks="$(control_socks_port "$dir" || true)"
  if [ -n "$socks" ]; then
    R_STAGE="S4"
    local check="" payload_url="${BRIDGEHOP_PAYLOAD_URL:-https://check.torproject.org/}"
    check="$(env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
      curl -fsS --noproxy '*' --max-time 30 \
        --socks5-hostname "127.0.0.1:$socks" \
        https://check.torproject.org/api/ip 2>/dev/null || true)"
    if grep -Eq '"IsTor"[[:space:]]*:[[:space:]]*true' <<<"$check"; then
      R_BYTES="$(env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        curl -fsS --noproxy '*' --max-time 60 -o /dev/null \
          -w '%{size_download}' --socks5-hostname "127.0.0.1:$socks" \
          "$payload_url" 2>/dev/null || echo 0)"
      [ "${R_BYTES:-0}" -gt 0 ] 2>/dev/null && R_VERDICT="VERIFIED"
    fi
  fi
  kill "$tor_pid" 2>/dev/null || true; wait "$tor_pid" 2>/dev/null || true
  rm -rf "$dir"
  R_DURATION=$(( $(now_epoch) - start ))
  return 0
}
bridge_preflight() {
  local date_hdr="" remote_epoch="" skew=0
  date_hdr="$(curl -fsSI --noproxy '*' --max-time 10 \
               https://check.torproject.org/ 2>/dev/null \
               | sed -n 's/^[Dd]ate:[[:space:]]*//p' | tr -d '\r' | head -n1 || true)"
  if [ -n "$date_hdr" ]; then
    remote_epoch="$(date -d "$date_hdr" +%s 2>/dev/null || true)"
    if [ -n "$remote_epoch" ]; then
      skew=$(( $(now_epoch) - remote_epoch )); [ "$skew" -lt 0 ] && skew=$((-skew))
      [ "$skew" -gt 300 ] \
        && warn "clock skew ~${skew}s vs check.torproject.org — Tor may fail (clock_skew); fix device time"
    fi
  else
    warn "network preflight: could not reach check.torproject.org directly (local_network_down or filtered); bridge results may be unrepresentative"
  fi
  local links=""
  if have ip; then links="$(ip link show 2>/dev/null || true)"; fi
  if grep -Eq 'tun[0-9]|wg[0-9]|ppp[0-9]' <<<"$links"; then
    warn "VPN/tunnel interface detected — results are tagged NOT representative of the raw ISP path"
  fi
}
run_bridge_tests() { # run_bridge_tests LINES_FILE RECHECK(0/1)
  local lines_file="$1" recheck="${2:-0}"
  bootstrap need-bridges
  require_tools curl jq
  ensure_dirs
  detect_cmethods
  bridge_preflight
  local total=0
  total="$(grep -c . "$lines_file" || true)"
  if [ "$MAX_CANDIDATES" -gt 12 ] && [ "$OPT_YES" != 1 ]; then
    confirm "Test up to $MAX_CANDIDATES bridges (above the default cap of 12)?" \
      || die "$EX_USAGE" "larger bridge scans need consent (--yes or interactive confirmation)"
  fi
  local budget_mb=$(( MAX_CANDIDATES * 2 ))
  msg "bridge test: $total candidate(s), cap $MAX_CANDIDATES, 1 at a time, stop after $STOP_AFTER VERIFIED, data budget ≈ ${budget_mb} MB worst case. Nothing is uploaded."
  local results="$BRIDGE_DIR/results.tsv" working="$BRIDGE_DIR/working-bridges.txt"
  local report="$BRIDGE_DIR/report.json"
  : >"$results"; : >"$working"; chmod 600 "$results" "$working"
  local session; session="$(now_epoch)-$$"
  local tested=0 verified=0 line norm hash first_epoch=""
  if [ "$LANG_SEL" = "fa" ]; then
    printf '%-14s %-12s %-6s %-10s %s\n' "نتیجه" "انتقال" "مرحله" "بوت‌استرپ" "شناسه"
  else
    printf '%-14s %-12s %-6s %-10s %s\n' "VERDICT" "TRANSPORT" "STAGE" "BOOTSTRAP" "ID"
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    [ "$tested" -ge "$MAX_CANDIDATES" ] && break
    [ "$verified" -ge "$STOP_AFTER" ] && break
    norm="$(normalize_bridge_line "$line")"
    [ -n "$norm" ] || continue
    case "$norm" in '#'*) continue ;; esac
    tested=$((tested + 1))
    [ "$tested" -gt 1 ] && [ "$JITTER_SECS" -gt 0 ] 2>/dev/null \
      && sleep $((RANDOM % (JITTER_SECS + 1))) || true
    R_DURATION=0
    test_one_bridge "$norm"
    local verdict="$R_VERDICT"
    if [ "$recheck" = 1 ] && [ "$verdict" = "VERIFIED" ]; then
      first_epoch="$(awk -F'\t' -v l="$norm" '$1 == l {print $2}' \
                      "$BRIDGE_DIR/verified.tsv" 2>/dev/null | head -n1)"
      if [ -n "$first_epoch" ] && [ $(( $(now_epoch) - first_epoch )) -ge 600 ]; then
        verdict="STABLE"
      fi
    fi
    hash="$(printf '%s' "$norm" | sha256sum | cut -c1-16)"
    printf '%-14s %-12s %-6s %-10s %s\n' \
      "$verdict" "${B_TRANSPORT:-?}" "$R_STAGE" "${R_BOOT:-0}%" "$hash"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$hash" "${B_TRANSPORT:-unknown}" \
      "$verdict" "$R_STAGE" "${R_BOOT:-0}" "${R_BYTES:-0}" "${R_DURATION:-0}" >>"$results"
    if [ "$verdict" = "VERIFIED" ] || [ "$verdict" = "STABLE" ]; then
      verified=$((verified + 1))
      printf '%s\n' "$norm" >>"$working"
      # Remember for --recheck (S5), keeping the FIRST verified epoch.
      touch "$BRIDGE_DIR/verified.tsv"; chmod 600 "$BRIDGE_DIR/verified.tsv"
      if ! awk -F'\t' -v l="$norm" '$1 == l {found=1} END {exit !found}' \
             "$BRIDGE_DIR/verified.tsv"; then
        printf '%s\t%s\t%s\n' "$norm" "$(now_epoch)" "$session" \
          >>"$BRIDGE_DIR/verified.tsv"
      fi
    fi
  done <"$lines_file"
  # Redacted report: hashes only — no endpoints, fingerprints, SNI/fronts.
  jq -Rn --arg session "$session" --argjson tested "$tested" \
    --argjson verified "$verified" '
    {session: $session, tested: $tested, verified: $verified,
     results: [inputs | split("\t") |
       {id: .[0], transport: .[1], verdict: .[2], stage: .[3],
        bootstrap_pct: (.[4] | tonumber), bytes: (.[5] | tonumber),
        duration_s: (.[6] | tonumber)}]}' \
    <"$results" >"$report"
  chmod 600 "$report"
  msg "bridge test: $verified VERIFIED of $tested tested"
  msg "working bridges (VERIFIED/STABLE only): $working"
  msg "redacted report: $report"
  state_set last_session "$session"
}
gather_bridge_lines() { # echoes path to a deduped candidate file
  local out; out="$(mktemp)"; chmod 600 "$out"
  if [ -n "$MODE_ARG" ] && [ "$MODE_ARG" != "-" ]; then
    [ -f "$MODE_ARG" ] || die "$EX_USAGE" "bridge file not found: $MODE_ARG"
    cat "$MODE_ARG" >>"$out"
  elif [ -n "${BRIDGEHOP_BRIDGE_SOURCES:-}" ]; then
    local url old_ifs="$IFS"; IFS=','
    for url in $BRIDGEHOP_BRIDGE_SOURCES; do
      IFS="$old_ifs"
      msg "sources: fetching $url" >&2
      curl -fsSL --max-time 30 "$url" >>"$out" \
        || warn "source failed (continuing with others): $url"
      IFS=','
    done
    IFS="$old_ifs"
  elif is_tty; then
    msg "paste bridge lines, then Ctrl-D:" >&2
    cat >>"$out"
  else
    cat >>"$out"   # stdin
  fi
  local dedup="$out.dedup"
  awk 'NF && !seen[$0]++' "$out" >"$dedup"
  rm -f "$out"; printf '%s' "$dedup"
}

# -------------------------------------------------------------------- modes
mode_doctor() {
  local missing=0 c re=""
  msg "doctor: Termux detected: $(is_termux && echo yes || echo no)"
  for c in gh git openssl keytool apksigner aapt jq curl unzip zip tar \
           sha256sum cmp base64; do
    if have "$c"; then msg "doctor: ok      $c"
    else
      msg "doctor: MISSING $c"
      msg "doctor:   fix: pkg install -y $(pkg_for_cmd "$c")"
      missing=1
    fi
  done
  # readelf OR llvm-readelf (Termux binutils ships no readelf — field).
  if re="$(readelf_cmd)"; then
    msg "doctor: ok      $re (readelf for 16 KB alignment)"
  else
    msg "doctor: MISSING readelf/llvm-readelf"
    msg "doctor:   fix: pkg install -y llvm"
    missing=1
  fi
  # Present-but-unrunnable tools (broken libcrypto linkage — field).
  local broken; broken="$(broken_linkage)"
  if [ -n "$broken" ]; then
    msg "doctor: BROKEN $broken (present but cannot run; broken library linkage)"
    print_linkage_repair "doctor"
    missing=1
  fi
  for c in tor lyrebird age zipalign termux-api; do
    if have "$c"; then msg "doctor: ok      $c (optional)"
    else msg "doctor: absent  $c (optional; related checks report UNVERIFIED/UNSUPPORTED)"; fi
  done
  if ! have tor || { ! have lyrebird && ! have obfs4proxy; }; then
    msg "doctor:   bridge tests need tor + a PT binary; fix: pkg install -y tor lyrebird"
    msg "doctor:   (or just run --test-bridges; bootstrap installs them)"
  fi
  if have gh; then
    if gh auth status >/dev/null 2>&1; then msg "doctor: gh authenticated"
    else
      msg "doctor: gh NOT authenticated (device login or GH_TOKEN needed)"
      print_login_guidance
      missing=1
    fi
  fi
  resolve_repo; msg "doctor: repo $REPO"
  msg "doctor: state step=$(state_get step) version=$(state_get version) run=$(state_get run_id)"
  local phone; phone="$(phone_cert)"
  if [ -n "$phone" ]; then msg "doctor: phone key cert ${phone:0:16}…"
  else msg "doctor: no phone key yet"; fi
  [ "$missing" = 0 ] || die "$EX_TOOL" "doctor found missing tools/login (see above)"
  msg "doctor: OK"
}
mode_dry_run() {
  resolve_repo
  msg "dry-run plan (nothing will be changed):"
  msg "  repo: $REPO   version: ${VERSION:-<derived: bump latest published patch>}"
  msg "  1. bootstrap Termux packages (skipped off-Termux / BRIDGEHOP_SKIP_BOOTSTRAP=1)"
  msg "  2. gh login (device login once, or GH_TOKEN)"
  msg "  3. signing key: reuse phone key; create RSA-4096 PKCS12 only if no"
  msg "     published signer / variable / secrets exist (else refuse, exit 4)"
  msg "  4. upload 3 secrets via stdin + ANDROID_CERT_SHA256 variable; confirm list"
  msg "  5. encrypted authenticated key backup + test-restore"
  msg "  6. refuse failing commit; dispatch release.yml version input"
  msg "     (or push v* tag with --tag); follow only the bound run (V3)"
  msg "  7. download run-bound assets (V4); verify APK (V1/V6, package,"
  msg "     versionCode, ABIs, 16 KB alignment, SHA256SUMS, attestation)"
  if [ "$OPT_PUBLISH" = 1 ]; then
    msg "  8. publish draft (--publish given), re-download + re-verify public APK"
  else
    msg "  8. leave draft unpublished (no --publish); report verified APK path"
  fi
  msg "  published releases are never overwritten (V2, exit 7)"
}
mode_status() {
  msg "status: home=$BH_HOME"
  local k
  for k in step version release_tag run_id run_sha run_ref cert_sha256 \
           secrets_cert upload_pending backup_file backup_format \
           published_tag verified_apk; do
    msg "status: $k=$(state_get "$k")"
  done
  local phone; phone="$(phone_cert)"
  if [ -n "$phone" ]; then msg "status: phone key cert ${phone:0:16}…";
  else msg "status: no usable phone key"; fi
  resolve_repo
  if have gh && gh auth status >/dev/null 2>&1; then
    msg "status: secrets present: $(secret_names_present | tr '\n' ' ')"
    msg "status: ANDROID_CERT_SHA256=$(variable_cert | cut -c1-16)…"
  else
    msg "status: GitHub state UNVERIFIED (gh missing/not authenticated)"
  fi
}
mode_self_test() {
  local fails=0
  if [ "$(normalize_bridge_line '‏obfs4 1.2.3.4:۴۴۳ cert=abc')" = "obfs4 1.2.3.4:443 cert=abc" ]; then
    msg "self-test: normalize (bidi+Persian digits) ok"
  else err "self-test: normalize FAILED"; fails=1; fi
  if parse_bridge_line "obfs4 1.2.3.4:443 cert=abc iat-mode=0" \
    && [ "$B_TRANSPORT" = "obfs4" ]; then
    msg "self-test: parse valid bridge ok"
  else err "self-test: parse FAILED"; fails=1; fi
  if parse_bridge_line "obfs4 1.2.3.4:99999"; then
    err "self-test: invalid port accepted"; fails=1
  else msg "self-test: invalid port rejected ok"; fi
  register_secret "selftest-secret-value"
  case "$(redact 'token selftest-secret-value here')" in
    *selftest-secret-value*) err "self-test: redact FAILED"; fails=1 ;;
    *) msg "self-test: redact ok" ;;
  esac
  # Backup encrypt/decrypt + tamper detection, fully offline.
  local tmp; tmp="$(mktemp -d)"; chmod 700 "$tmp"
  mkdir -p "$tmp/payload"; printf 'key-material' >"$tmp/payload/f"
  tar -czf "$tmp/in.tar.gz" -C "$tmp" payload
  BACKUP_PASS="self-test-passphrase"; export BACKUP_PASS
  register_secret "$BACKUP_PASS"
  backup_encrypt "$tmp/in.tar.gz" "$tmp/backup.bhbak" >/dev/null
  if backup_decrypt "$tmp/backup.bhbak" "$tmp/out.tar.gz" \
     && cmp -s "$tmp/in.tar.gz" "$tmp/out.tar.gz"; then
    msg "self-test: authenticated backup round-trip ok"
  else err "self-test: backup round-trip FAILED"; fails=1; fi
  printf 'X' >>"$tmp/backup.bhbak"
  if backup_decrypt "$tmp/backup.bhbak" "$tmp/out2.tar.gz" 2>/dev/null; then
    err "self-test: tampered backup was NOT detected"; fails=1
  else msg "self-test: backup tamper detected ok"; fi
  rm -rf "$tmp"
  [ "$fails" = 0 ] || die "$EX_VERIFY" "self-test failures above"
  msg "self-test: OK"
}
mode_autopilot() {
  start_log
  bootstrap
  gh_login
  resolve_repo
  derive_version
  local st; st="$(release_state "$VERSION")"
  if [ "$st" = "published" ] && [ "$(state_get published_tag)" != "$VERSION" ]; then
    die "$EX_PUBLISHED" "release $VERSION is already PUBLISHED; refusing to overwrite its assets (V2). Bump --version."
  fi
  ensure_key
  local phone; phone="$(phone_cert)"
  if [ "$OPT_REUPLOAD" = 1 ] || [ "$(state_get upload_pending)" = 1 ] \
     || [ "$(state_get secrets_cert)" != "$phone" ]; then
    upload_secrets
  else
    msg "secrets: already uploaded for this key (use --reupload to force)"
  fi
  create_backup
  if [ "$OPT_REUPLOAD" = 1 ] && [ "$OPT_PUBLISH" != 1 ]; then
    msg "report: secrets re-uploaded and backup verified; not building (--reupload only)"
    return 0
  fi
  if [ "$st" = "published" ]; then   # our own recorded publish: resume-verify
    VERIFIED_APK_PATH="$(state_get verified_apk)"
    publish_release
    msg "report: $VERSION already published and re-verified"
    return 0
  fi
  if [ "$st" = "draft" ] && [ -z "$(state_get run_id)" ]; then
    confirm "A draft release $VERSION already exists; reuse it for this build?" \
      || die "$EX_PUBLISHED" "draft $VERSION exists and reuse was not confirmed; pick another --version or pass --yes"
  fi
  default_ref_and_sha
  check_commit_green
  dispatch_build
  watch_run "$(state_get run_id)"
  download_and_verify
  publish_release
  msg "report: $VERSION build run $(state_get run_id) verified; APK $VERIFIED_APK_PATH"
  notify "BridgeHop $VERSION verified"
}
main() {
  [ -n "${GH_TOKEN:-}" ] && register_secret "$GH_TOKEN"
  [ -n "${BACKUP_PASS:-}" ] && register_secret "$BACKUP_PASS"
  parse_args "$@"
  state_load
  case "$MODE" in
    doctor) mode_doctor ;;
    dry-run) mode_dry_run ;;
    status) mode_status ;;
    self-test) mode_self_test ;;
    verify)
      resolve_repo
      verify_apk "$MODE_ARG" 0 "${BRIDGEHOP_MIN_VERSION_CODE:-}" \
        || die "$EX_VERIFY" "APK verification failed: $MODE_ARG"
      if [ "${BRIDGEHOP_REQUIRE_ATTESTATION:-0}" = 1 ]; then
        verify_attestation "$MODE_ARG" "$(state_get run_sha)" \
          || die "$EX_VERIFY" "attestation verification failed: $MODE_ARG"
        msg "verify: attestation OK"
      fi
      msg "verify: $MODE_ARG OK" ;;
    watch)
      gh_login; resolve_repo
      [ -n "$(state_get run_sha)" ] \
        || warn "no recorded binding in state; run identity UNVERIFIED (V3 cannot be checked)"
      state_set run_id "$MODE_ARG"
      watch_run "$MODE_ARG" ;;
    restore|import)
      start_log; restore_backup_file "$MODE_ARG"
      if [ "$OPT_REUPLOAD" = 1 ]; then
        gh_login; resolve_repo; upload_secrets; create_backup
      else
        msg "next: re-run the autopilot (or --restore … --reupload) to upload secrets and back up"
      fi ;;
    test-bridges)
      start_log
      local lines; lines="$(gather_bridge_lines)"
      run_bridge_tests "$lines" 0; rm -f "$lines" ;;
    recheck)
      start_log; ensure_dirs
      [ -f "$BRIDGE_DIR/verified.tsv" ] \
        || die "$EX_USAGE" "no saved VERIFIED bridges to recheck"
      local saved; saved="$(mktemp)"; chmod 600 "$saved"
      cut -f1 "$BRIDGE_DIR/verified.tsv" >"$saved"
      run_bridge_tests "$saved" 1; rm -f "$saved" ;;
    autopilot) mode_autopilot ;;
    *) die "$EX_USAGE" "unknown mode: $MODE" ;;
  esac
}
main "$@"
