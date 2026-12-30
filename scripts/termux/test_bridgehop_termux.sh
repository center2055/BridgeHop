#!/usr/bin/env bash
# Tests for bridgehop-termux.sh — hermetic, no network, no real GitHub.
# Fake gh returns JSON and executes the REAL jq for --jq filters (V5).
# Fake apksigner/aapt/keytool/curl/tor/lyrebird/zipalign via PATH stubs.
# Real jq/openssl/zip/unzip/tar/sha256sum are used. No Python.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AUTOPILOT="$SCRIPT_DIR/bridgehop-termux.sh"
PASS=0 FAIL=0 FAILED_NAMES=""
T="" STUBBIN="" FAKE="" BH=""
OUT="" ERR="" RC=0

ok() { PASS=$((PASS + 1)); printf 'ok %d - %s\n' $((PASS + FAIL)) "$1"; }
not_ok() {
  FAIL=$((FAIL + 1)); FAILED_NAMES="$FAILED_NAMES $1"
  printf 'not ok %d - %s\n' $((PASS + FAIL)) "$1"
  [ -n "${2:-}" ] && printf '    %s\n' "$2"
}
assert_eq() { # name expected actual
  if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1" "expected [$2] got [$3]"; fi
}
assert_contains() { # name file needle
  if grep -qF -- "$3" "$2" 2>/dev/null; then ok "$1";
  else not_ok "$1" "missing [$3] in $2"; fi
}
assert_not_contains() { # name file needle
  if grep -qF -- "$3" "$2" 2>/dev/null; then not_ok "$1" "found forbidden [$3] in $2";
  else ok "$1"; fi
}
run_cmd() { # run_cmd args… — captures OUT/ERR/RC; env via caller exports
  OUT="$T/out.txt"; ERR="$T/err.txt"; : >"$OUT"; : >"$ERR"
  bash "$AUTOPILOT" "$@" >"$OUT" 2>"$ERR" </dev/null
  RC=$?
}
assert_rc() { assert_eq "$1 (exit $2)" "$2" "$RC"; }

# ------------------------------------------------------------------- stubs
write_stubs() {
  mkdir -p "$STUBBIN" "$FAKE/assets" "$FAKE/runs" "$FAKE/secret-values" \
           "$FAKE/template-assets" "$FAKE/artifacts"
  printf 'main\n' >"$FAKE/default_branch"
  printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' >"$FAKE/head_sha"
  printf '0\n' >"$FAKE/checks_failed"; printf 'success\n' >"$FAKE/combined"
  printf 'success\n' >"$FAKE/run_conclusion"; printf '0\n' >"$FAKE/rerun_fixes"
  printf '1\n' >"$FAKE/artifacts_enabled"; printf 'ok\n' >"$FAKE/attestation"
  printf '100\n' >"$FAKE/run_counter"; : >"$FAKE/releases.tsv"
  : >"$FAKE/secrets.list"; : >"$FAKE/argv.log"; : >"$FAKE/failed.log"
  rm -f "$FAKE/variable.txt"

  cat >"$STUBBIN/gh" <<'FAKE_GH'
#!/usr/bin/env bash
# Fake gh: JSON out, REAL jq executes --jq filters (V5). State in $FAKE_GH_DIR.
set -uo pipefail
F="${FAKE_GH_DIR:?}"
printf '%q ' "$@" >>"$F/argv.log"; printf '\n' >>"$F/argv.log"
JQ_FILTER=""; ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --jq|-q) JQ_FILTER="$2"; shift 2 ;;
    --repo) shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
emit() { # JSON on stdin; apply real jq if a filter was given
  if [ -n "$JQ_FILTER" ]; then jq -r "$JQ_FILTER"; else cat; fi
}
arg_after() { local flag="$1"; shift; while [ $# -gt 0 ]; do
  [ "$1" = "$flag" ] && { printf '%s' "$2"; return; }; shift; done; }
cmd="${ARGS[0]:-} ${ARGS[1]:-}"
case "$cmd" in
  "--version "*) echo "gh version 2.0.0 (fake)"; exit 0 ;;
  "auth status")
    [ -f "$F/auth_fail" ] && exit 1; echo "Logged in"; exit 0 ;;
  "auth login")
    if [ -f "$F/auth_login_interrupt" ]; then
      kill -INT "$PPID" 2>/dev/null; exit 130
    fi
    rm -f "$F/auth_fail"; echo "Logged in"; exit 0 ;;
  "repo view")
    jq -n --arg b "$(cat "$F/default_branch")" '{defaultBranchRef:{name:$b}}' | emit ;;
  "release list")
    [ -f "$F/release_list_fail" ] && { echo "api error" >&2; exit 1; }
    if [ -s "$F/releases.tsv" ]; then
      jq -Rn '[inputs | split("\t") |
        {tagName:.[0], isDraft:(.[1]=="1"), isPrerelease:false,
         publishedAt:"2026-01-01T00:00:00Z"}]' <"$F/releases.tsv" | emit
    else echo '[]' | emit; fi ;;
  "release view")
    tag="${ARGS[2]}"
    draft="$(awk -F'\t' -v t="$tag" '$1==t{print $2}' "$F/releases.tsv")"
    [ -n "$draft" ] || { echo "release not found" >&2; exit 1; }
    assets='[]'
    if [ -d "$F/assets/$tag" ]; then
      assets="$(find "$F/assets/$tag" -maxdepth 1 -type f -printf '%f\n' \
                 | jq -Rn '[inputs | {name:.}]')"
    fi
    jq -n --argjson d "$([ "$draft" = 1 ] && echo true || echo false)" \
          --argjson a "$assets" '{isDraft:$d, assets:$a}' | emit ;;
  "release download")
    tag="${ARGS[2]}"; pat="$(arg_after --pattern "${ARGS[@]}")"
    dir="$(arg_after --dir "${ARGS[@]}")"; mkdir -p "$dir"
    [ -f "$F/assets/$tag/$pat" ] || { echo "asset not found" >&2; exit 1; }
    cp "$F/assets/$tag/$pat" "$dir/$pat" ;;
  "release edit")
    tag="${ARGS[2]}"
    awk -F'\t' -v OFS='\t' -v t="$tag" '$1==t{$2=0} {print}' \
      "$F/releases.tsv" >"$F/releases.tmp" && mv "$F/releases.tmp" "$F/releases.tsv" ;;
  "release create")
    tag="${ARGS[2]}"; printf '%s\t1\n' "$tag" >>"$F/releases.tsv"
    mkdir -p "$F/assets/$tag" ;;
  "secret set")
    name="${ARGS[2]}"; cat >"$F/secret-values/$name"
    grep -qx "$name" "$F/secrets.list" || echo "$name" >>"$F/secrets.list" ;;
  "secret list")
    jq -Rn '[inputs | {name:.}]' <"$F/secrets.list" | emit ;;
  "variable set") cat >"$F/variable.txt" ;;
  "variable get")
    [ -f "$F/variable.txt" ] || { echo "variable not found" >&2; exit 1; }
    jq -n --arg v "$(cat "$F/variable.txt")" \
      '{name:"ANDROID_CERT_SHA256", value:$v}' | emit ;;
  "variable list")
    if [ -f "$F/variable.txt" ]; then
      jq -n --arg v "$(cat "$F/variable.txt")" \
        '[{name:"ANDROID_CERT_SHA256", value:$v}]' | emit
    else echo '[]' | emit; fi ;;
  "workflow run")
    # Simulate CI: sign the template APK with the uploaded keystore secret,
    # create the draft release + assets (+ run artifacts if enabled).
    version="$(arg_after -f "${ARGS[@]}")"; version="${version#version=}"
    ref="$(arg_after --ref "${ARGS[@]}")"
    id=$(( $(cat "$F/run_counter") + 1 )); echo "$id" >"$F/run_counter"
    mkdir -p "$F/assets/$version" "$F/artifacts/$id"
    cert="0000000000000000000000000000000000000000000000000000000000000000"
    if [ -s "$F/secret-values/ANDROID_KEYSTORE_BASE64" ]; then
      base64 -d <"$F/secret-values/ANDROID_KEYSTORE_BASE64" >"$F/ci-key.p12" 2>/dev/null
      BH_KS_PASS="$(cat "$F/secret-values/ANDROID_KEYSTORE_PASSWORD" 2>/dev/null)"
      cert="$(BH_KS_PASS="$BH_KS_PASS" openssl pkcs12 -in "$F/ci-key.p12" \
               -passin env:BH_KS_PASS -clcerts -nokeys 2>/dev/null \
               | openssl x509 -outform DER 2>/dev/null \
               | sha256sum | awk '{print $1}')"
      [ -n "$cert" ] || cert="0000000000000000000000000000000000000000000000000000000000000000"
    fi
    for tpl in "$F"/template-assets/*; do
      [ -f "$tpl" ] || continue
      base="$(basename "$tpl")"; base="${base//__VERSION__/${version#v}}"
      case "$base" in
        *.apk)
          stage="$(mktemp -d)"; (cd "$stage" && unzip -q "$tpl")
          sed -i "s/__SIGNER__/$cert/g" "$stage/META-INF/bridgehop-signer.txt"
          (cd "$stage" && zip -qr "$F/assets/$version/$base" .)
          rm -rf "$stage" ;;
        SHA256SUMS*) : ;; # regenerated below, after the APK exists
        *) cp "$tpl" "$F/assets/$version/$base" ;;
      esac
    done
    apk="$(find "$F/assets/$version" -name '*.apk' | head -n1)"
    if [ -n "$apk" ]; then
      (cd "$F/assets/$version" && sha256sum "$(basename "$apk")" >SHA256SUMS)
      if [ "$(cat "$F/artifacts_enabled")" = 1 ]; then
        cp "$F/assets/$version/"* "$F/artifacts/$id/" 2>/dev/null || true
      fi
    fi
    grep -q "^$version	" "$F/releases.tsv" \
      || printf '%s\t1\n' "$version" >>"$F/releases.tsv"
    jq -n --argjson id "$id" --arg sha "$(cat "$F/head_sha")" \
      --arg ref "$ref" --arg concl "$(cat "$F/run_conclusion")" \
      --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      '{databaseId:$id, headSha:$sha, headBranch:$ref,
        event:"workflow_dispatch", status:"completed", conclusion:$concl,
        createdAt:$created, workflowName:"Release",
        url:("https://example.invalid/runs/" + ($id|tostring)),
        jobs:[{name:"Android APK", status:"completed", conclusion:$concl,
               steps:[{name:"Build signed release APK", status:"completed",
                       conclusion:$concl}]}]}' >"$F/runs/$id.json" ;;
  "workflow enable") echo "enabled" ;;
  "run list")
    if ls "$F"/runs/*.json >/dev/null 2>&1; then
      jq -s '.' "$F"/runs/*.json | emit
    else echo '[]' | emit; fi ;;
  "run view")
    id="${ARGS[2]}"
    case " ${ARGS[*]} " in *" --log-failed "*)
      cat "$F/failed.log"; exit 0 ;; esac
    [ -f "$F/runs/$id.json" ] || { echo "run not found" >&2; exit 1; }
    emit <"$F/runs/$id.json" ;;
  "run rerun")
    id="${ARGS[2]}"
    if [ "$(cat "$F/rerun_fixes")" = 1 ] && [ -f "$F/runs/$id.json" ]; then
      jq '.conclusion="success" | .jobs[0].conclusion="success"' \
        "$F/runs/$id.json" >"$F/runs/$id.tmp" && mv "$F/runs/$id.tmp" "$F/runs/$id.json"
    fi ;;
  "run download")
    id="${ARGS[2]}"; dir="$(arg_after --dir "${ARGS[@]}")"
    if [ -d "$F/artifacts/$id" ] && [ -n "$(ls -A "$F/artifacts/$id" 2>/dev/null)" ]; then
      mkdir -p "$dir"; cp -r "$F/artifacts/$id/." "$dir/"
    else echo "no artifacts" >&2; exit 1; fi ;;
  "attestation verify")
    [ "$(cat "$F/attestation")" = ok ] || { echo "no attestation" >&2; exit 1; }
    echo "attestation verified" ;;
  "issue create") echo "https://example.invalid/issues/1" ;;
  "api "*)
    path="${ARGS[1]}"
    case "$path" in
      */commits/*/check-runs)
        n="$(cat "$F/checks_failed")"
        jq -n --argjson n "$n" \
          '{check_runs: [range($n) | {conclusion:"failure"}]}' | emit ;;
      */commits/*/status)
        jq -n --arg s "$(cat "$F/combined")" '{state:$s}' | emit ;;
      */commits/*)
        jq -n --arg sha "$(cat "$F/head_sha")" '{sha:$sha}' | emit ;;
      */git/ref/tags/*)
        tag="${path##*/}"
        [ -f "$F/tag-$tag" ] || exit 1
        jq -n --arg sha "$(cat "$F/tag-$tag")" '{object:{sha:$sha}}' | emit ;;
      */git/refs)
        ref="$(arg_after -f "${ARGS[@]}")"
        # second -f is sha; scan all
        sha=""; prev=""
        for a in "${ARGS[@]}"; do
          case "$a" in sha=*) sha="${a#sha=}" ;; ref=refs/tags/*) tag="${a#ref=refs/tags/}" ;; esac
        done
        printf '%s' "$sha" >"$F/tag-$tag"; echo '{}' | emit ;;
      *) echo "fake gh: unhandled api $path" >&2; exit 1 ;;
    esac ;;
  *) echo "fake gh: unhandled command: $cmd ${ARGS[*]}" >&2; exit 1 ;;
esac
FAKE_GH

  cat >"$STUBBIN/keytool" <<'FAKE_KEYTOOL'
#!/usr/bin/env bash
# Fake keytool backed by a REAL PKCS12 (openssl): one password opens store
# and key, cert digest is the real SHA-256 of the certificate DER.
# (2048-bit here for test speed; the autopilot requests RSA-4096.)
set -uo pipefail
mode="" ks="" alias=""
while [ $# -gt 0 ]; do
  case "$1" in
    -genkeypair) mode=gen ;;
    -list) mode=list ;;
    -keystore) ks="$2"; shift ;;
    -alias) alias="$2"; shift ;;
  esac; shift
done
if [ "$mode" = gen ]; then
  tmp="$(mktemp -d)"
  openssl req -x509 -newkey rsa:2048 -keyout "$tmp/key.pem" \
    -out "$tmp/cert.pem" -days 10000 -nodes -subj "/CN=BridgeHop" \
    >/dev/null 2>&1 || { rm -rf "$tmp"; exit 1; }
  openssl pkcs12 -export -inkey "$tmp/key.pem" -in "$tmp/cert.pem" \
    -name "$alias" -passout env:BH_KS_PASS -out "$ks" >/dev/null 2>&1 \
    || { rm -rf "$tmp"; exit 1; }
  rm -rf "$tmp"; exit 0
fi
if [ "$mode" = list ]; then
  [ -f "$ks" ] || exit 1
  pem="$(openssl pkcs12 -in "$ks" -passin env:BH_KS_PASS -clcerts -nokeys 2>/dev/null)" \
    || { echo "keytool error: password incorrect" >&2; exit 1; }
  printf '%s\n' "$pem" | grep -q "friendlyName: $alias" \
    || { echo "keytool error: alias not found" >&2; exit 1; }
  cert="$(printf '%s\n' "$pem" | openssl x509 -outform DER 2>/dev/null \
           | sha256sum | awk '{print $1}' | tr 'a-f' 'A-F' \
           | sed -E 's/(..)/\1:/g; s/:$//')"
  printf 'Alias name: %s\nCertificate fingerprints:\n\t SHA256: %s\n' "$alias" "$cert"
  exit 0
fi
exit 1
FAKE_KEYTOOL

  cat >"$STUBBIN/apksigner" <<'FAKE_APKSIGNER'
#!/usr/bin/env bash
set -uo pipefail
apk="${@: -1}"
unzip -p "$apk" META-INF/bridgehop-signer.txt 2>/dev/null || exit 1
FAKE_APKSIGNER

  cat >"$STUBBIN/aapt" <<'FAKE_AAPT'
#!/usr/bin/env bash
set -uo pipefail
case "${1:-} ${2:-}" in
  "dump badging") unzip -p "$3" badging.txt 2>/dev/null || exit 1 ;;
  "dump xmltree") unzip -p "$3" xmltree.txt 2>/dev/null || echo '<manifest>' ;;
  *) exit 1 ;;
esac
FAKE_AAPT

  cat >"$STUBBIN/curl" <<'FAKE_CURL'
#!/usr/bin/env bash
set -uo pipefail
args=" $* "
case "$args" in
  *--socks5-hostname*api/ip*) echo '{"IsTor":true,"IP":"192.0.2.1"}' ;;
  *--socks5-hostname*) printf '262144' ;;
  *" -I "*|*"-fsSI"*) printf 'HTTP/2 200\r\nDate: %s\r\n\r\n' "$(date -u '+%a, %d %b %Y %H:%M:%S GMT')" ;;
  *api/ip*) echo '{"IsTor":false,"IP":"198.51.100.1"}' ;;
  *) echo '<html>ok</html>' ;;
esac
FAKE_CURL

  cat >"$STUBBIN/tor" <<'FAKE_TOR'
#!/usr/bin/env bash
set -uo pipefail
torrc=""
while [ $# -gt 0 ]; do [ "$1" = -f ] && torrc="$2"; shift; done
log="$(sed -n 's/^Log notice file //p' "$torrc")"
cport_file="$(sed -n 's/^ControlPortWriteToFile //p' "$torrc")"
data="$(sed -n 's/^DataDirectory //p' "$torrc")"
mkdir -p "$data" "$(dirname "$log")"
printf 'PORT=127.0.0.1:19051\n' >"$cport_file"
printf 'cookie-bytes' >"$data/../control_auth_cookie"
if grep -q '203.0.113.99' "$torrc"; then
  printf '[notice] Bootstrapped 10%% (conn): Connecting\n' >"$log"
else
  printf '[notice] Opened Socks listener connection (ready) on 127.0.0.1:19050\n' >"$log"
  printf '[notice] Bootstrapped 100%% (done): Done\n' >>"$log"
fi
sleep 30
FAKE_TOR

  cat >"$STUBBIN/lyrebird" <<'FAKE_LYREBIRD'
#!/usr/bin/env bash
for t in obfs4 meek_lite webtunnel snowflake; do
  echo "CMETHOD $t socks5 127.0.0.1:0"
done
echo "CMETHODS DONE"
FAKE_LYREBIRD

  cat >"$STUBBIN/zipalign" <<'FAKE_ZIPALIGN'
#!/usr/bin/env bash
exit 0
FAKE_ZIPALIGN
  chmod +x "$STUBBIN"/*
}

setup_env() {
  [ -n "$T" ] && rm -rf "$T"
  T="$(mktemp -d)"; STUBBIN="$T/bin"; FAKE="$T/fake-gh"; BH="$T/home"
  mkdir -p "$STUBBIN" "$FAKE" "$BH"
  write_stubs
  export PATH="$STUBBIN:$PATH"
  export FAKE_GH_DIR="$FAKE" BRIDGEHOP_HOME="$BH"
  export BRIDGEHOP_SKIP_BOOTSTRAP=1 BRIDGEHOP_POLL_SECS=0
  export BRIDGEHOP_JITTER_SECS=0 BRIDGEHOP_BRIDGE_POLL=0.1
  export BRIDGEHOP_BOOTSTRAP_TIMEOUT=5
  export GH_TOKEN="test-gh-token-SECRETVALUE"
  export BACKUP_PASS="test-backup-pass-SECRETVALUE"
  unset BRIDGEHOP_EXPECT_CERT BRIDGEHOP_MIN_VERSION_CODE \
        BRIDGEHOP_REQUIRE_ATTESTATION BRIDGEHOP_OFFLINE_VERIFY \
        BRIDGEHOP_VERSION BRIDGEHOP_REPO FAKE_KEYTOOL_SEED BH_LANG \
        BRIDGEHOP_READELF PREFIX || true
}

# ----------------------------------------------------------------- fixtures
# make_apk FILE SIGNER_HEX [DN] [PKG] [VCODE] [DEBUGGABLE 0/1] [ABIS] [SIGNER2]
make_apk() {
  local file="$1" signer="$2" dn="${3:-CN=BridgeHop}"
  local pkg="${4:-org.bridgehop.app}" vcode="${5:-200}"
  local debuggable="${6:-0}" abis="${7:-both}" signer2="${8:-}"
  local stage; stage="$(mktemp -d)"
  mkdir -p "$stage/META-INF"
  {
    echo "Verifies"
    echo "Signer #1 certificate DN: $dn"
    echo "Signer #1 certificate SHA-256 digest: $signer"
    if [ -n "$signer2" ]; then
      echo "Signer #2 certificate DN: CN=Second"
      echo "Signer #2 certificate SHA-256 digest: $signer2"
    fi
  } >"$stage/META-INF/bridgehop-signer.txt"
  {
    echo "package: name='$pkg' versionCode='$vcode' versionName='1.2.16'"
    [ "$debuggable" = 1 ] && echo "application-debuggable"
    echo "launchable-activity: name='org.bridgehop.app.MainActivity'"
  } >"$stage/badging.txt"
  if [ "$debuggable" = 1 ]; then
    echo 'A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff' >"$stage/xmltree.txt"
  else
    echo 'A: android:debuggable(0x0101000f)=(type 0x12)0x0' >"$stage/xmltree.txt"
  fi
  echo '<manifest/>' >"$stage/AndroidManifest.xml"
  case "$abis" in
    both) mkdir -p "$stage/lib/arm64-v8a" "$stage/lib/armeabi-v7a"
          echo so >"$stage/lib/arm64-v8a/libbridgehop.so"
          echo so >"$stage/lib/armeabi-v7a/libbridgehop.so" ;;
    arm64) mkdir -p "$stage/lib/arm64-v8a"
           echo so >"$stage/lib/arm64-v8a/libbridgehop.so" ;;
  esac
  (cd "$stage" && zip -qr "$file" .)
  rm -rf "$stage"
}
SIGNER_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SIGNER_B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
set_published() { # tag signer vcode
  mkdir -p "$FAKE/assets/$1"
  make_apk "$FAKE/assets/$1/bridgehop-$1-android-universal.apk" "$2" \
    "CN=BridgeHop" "org.bridgehop.app" "$3"
  printf '%s\t0\n' "$1" >>"$FAKE/releases.tsv"
}
make_template() { # template APK signed by fake CI with the uploaded key
  make_apk "$FAKE/template-assets/bridgehop-__VERSION__-android-universal.apk" \
    "__SIGNER__"
  echo "placeholder" >"$FAKE/template-assets/SHA256SUMS"
}
install_phone_key() { # seed password — creates key files like the autopilot
  mkdir -p "$BH/key"; chmod 700 "$BH/key"
  BH_KS_PASS="$2" FAKE_KEYTOOL_SEED="$1" \
    keytool -genkeypair -keystore "$BH/key/bridgehop-release.p12" \
      -alias bridgehop >/dev/null
  printf '%s' "$2" >"$BH/key/keystore-password"
  printf 'bridgehop' >"$BH/key/key-alias"
  keystore_cert_of "$BH/key/bridgehop-release.p12" "$2"
}
keystore_cert_of() { # file password -> cert SHA-256 hex
  BH_KS_PASS="$2" openssl pkcs12 -in "$1" -passin env:BH_KS_PASS \
    -clcerts -nokeys 2>/dev/null | openssl x509 -outform DER 2>/dev/null \
    | sha256sum | awk '{print $1}'
}
state_value() { sed -n "s/^$1=//p" "$BH/state" | head -n1; }

# -------------------------------------------------------------------- tests
test_basics() {
  setup_env
  run_cmd --help; assert_rc "help" 0
  assert_contains "help documents exit codes" "$OUT" "Exit codes"
  run_cmd --nonsense; assert_rc "unknown flag is usage error" 2
  run_cmd --dry-run; assert_rc "dry-run" 0
  assert_contains "dry-run shows plan" "$OUT" "dry-run plan"
  if [ -e "$BH/state" ]; then not_ok "dry-run creates no state"; else ok "dry-run creates no state"; fi
  run_cmd --self-test; assert_rc "self-test" 0
  assert_contains "self-test backup tamper" "$OUT" "tamper detected"
  run_cmd --status; assert_rc "status with no state" 0
  run_cmd --doctor; assert_rc "doctor with stub tools" 0
  rm "$STUBBIN/apksigner"
  run_cmd --doctor; assert_rc "doctor missing apksigner" 3
  assert_contains "doctor names missing tool" "$OUT" "MISSING apksigner"
  assert_contains "doctor gives exact pkg fix" "$OUT" \
    "fix: pkg install -y apksigner"
  # V5: fake gh really executes jq for --jq filters.
  local filtered
  filtered="$(gh repo view x/y --json defaultBranchRef --jq '.defaultBranchRef.name')"
  assert_eq "V5 fake gh executes real jq --jq" "main" "$filtered"
}

test_verify_apk() {
  setup_env
  make_apk "$T/good.apk" "$SIGNER_A"
  printf '%s' "$SIGNER_A" >"$FAKE/variable.txt"
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/good.apk"
  assert_rc "verify good APK" 0
  # V1: variable disagrees -> FAIL even though expected cert matches.
  printf '%s' "$SIGNER_B" >"$FAKE/variable.txt"
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/good.apk"
  assert_rc "V1 variable mismatch fails" 6
  assert_contains "V1 message" "$ERR" "ANDROID_CERT_SHA256"
  # V1: phone key disagrees -> FAIL even though variable matches APK.
  printf '%s' "$SIGNER_A" >"$FAKE/variable.txt"
  install_phone_key seed-phone "phone-pass" >/dev/null
  run_cmd --verify "$T/good.apk"
  assert_rc "V1 phone-key mismatch fails" 6
  assert_contains "V1 phone message" "$ERR" "phone-key"
  rm -rf "$BH/key"
  # V6: two signers rejected.
  make_apk "$T/multi.apk" "$SIGNER_A" "CN=BridgeHop" "org.bridgehop.app" 200 0 both "$SIGNER_B"
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/multi.apk"
  assert_rc "V6 multi-signer rejected" 6
  assert_contains "V6 message" "$ERR" "EXACTLY ONE signer"
  make_apk "$T/debug.apk" "$SIGNER_A" "CN=Android Debug, O=Android"
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/debug.apk"
  assert_rc "debug signer rejected" 6
  make_apk "$T/debuggable.apk" "$SIGNER_A" "CN=BridgeHop" "org.bridgehop.app" 200 1
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/debuggable.apk"
  assert_rc "debuggable APK rejected" 6
  make_apk "$T/wrongpkg.apk" "$SIGNER_A" "CN=BridgeHop" "org.example.other"
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/wrongpkg.apk"
  assert_rc "wrong package rejected" 6
  make_apk "$T/oneabi.apk" "$SIGNER_A" "CN=BridgeHop" "org.bridgehop.app" 200 0 arm64
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" run_cmd --verify "$T/oneabi.apk"
  assert_rc "missing armeabi-v7a rejected" 6
  BRIDGEHOP_EXPECT_CERT="$SIGNER_A" BRIDGEHOP_MIN_VERSION_CODE=200 \
    run_cmd --verify "$T/good.apk"
  assert_rc "versionCode not exceeding published rejected" 6
  run_cmd --verify "$T/does-not-exist.apk"
  assert_rc "verify missing file" 6
}

test_happy_publish() {
  setup_env; make_template
  run_cmd --publish --yes --version v1.2.16
  assert_rc "happy autopilot publish" 0
  assert_contains "published and re-verified" "$OUT" "public asset re-verified"
  # Secrets arrived via stdin, with the right values.
  local ks_pass0; ks_pass0="$(cat "$BH/key/keystore-password")"
  local phone_cert; phone_cert="$(keystore_cert_of "$BH/key/bridgehop-release.p12" "$ks_pass0")"
  local phone_file_hash; phone_file_hash="$(sha256sum "$BH/key/bridgehop-release.p12" | awk '{print $1}')"
  local uploaded_b64; uploaded_b64="$(cat "$FAKE/secret-values/ANDROID_KEYSTORE_BASE64")"
  local decoded_hash
  decoded_hash="$(printf '%s' "$uploaded_b64" | base64 -d | sha256sum | awk '{print $1}')"
  assert_eq "keystore secret round-trips byte-for-byte" "$phone_file_hash" "$decoded_hash"
  assert_eq "alias secret" "bridgehop" "$(cat "$FAKE/secret-values/ANDROID_KEY_ALIAS")"
  assert_eq "password secret matches phone file" \
    "$(cat "$BH/key/keystore-password")" \
    "$(cat "$FAKE/secret-values/ANDROID_KEYSTORE_PASSWORD")"
  local var_norm
  var_norm="$(tr -d ':' <"$FAKE/variable.txt" | tr 'A-F' 'a-f')"
  assert_eq "ANDROID_CERT_SHA256 pins phone key" "$phone_cert" "$var_norm"
  # No secret in argv / stdout / stderr / logs.
  local ks_pass; ks_pass="$(cat "$BH/key/keystore-password")"
  assert_not_contains "no GH_TOKEN in argv" "$FAKE/argv.log" "$GH_TOKEN"
  assert_not_contains "no backup pass in argv" "$FAKE/argv.log" "$BACKUP_PASS"
  assert_not_contains "no keystore pass in argv" "$FAKE/argv.log" "$ks_pass"
  assert_not_contains "no keystore b64 in argv" "$FAKE/argv.log" "$uploaded_b64"
  assert_not_contains "no GH_TOKEN in stdout" "$OUT" "$GH_TOKEN"
  assert_not_contains "no keystore pass in stdout" "$OUT" "$ks_pass"
  assert_not_contains "no backup pass in stderr" "$ERR" "$BACKUP_PASS"
  local log; log="$(find "$BH/logs" -name '*.log' -type f 2>/dev/null | sort | head -n1)"
  assert_not_contains "no GH_TOKEN in log" "$log" "$GH_TOKEN"
  assert_not_contains "no keystore pass in log" "$log" "$ks_pass"
  assert_not_contains "no ANDROID_KEY_PASSWORD secret used" "$FAKE/argv.log" \
    "ANDROID_KEY_PASSWORD"
  # Backup exists and state is resumable.
  if [ -f "$(state_value backup_file)" ]; then ok "encrypted backup created"
  else not_ok "encrypted backup created"; fi
  assert_eq "state published_tag" "v1.2.16" "$(state_value published_tag)"
  assert_eq "upload_pending cleared" "0" "$(state_value upload_pending)"
  # Idempotent re-run: already published by us -> re-verify, no re-edit.
  local edits_before; edits_before="$(grep -c 'release edit' "$FAKE/argv.log")"
  run_cmd --publish --yes --version v1.2.16
  assert_rc "idempotent re-run after publish" 0
  assert_eq "no second publish edit" "$edits_before" \
    "$(grep -c 'release edit' "$FAKE/argv.log")"
  # Tampered backup is detected and installs nothing.
  local backup; backup="$(state_value backup_file)"
  cp "$backup" "$T/tampered.bhbak"; printf 'X' >>"$T/tampered.bhbak"
  run_cmd --restore "$T/tampered.bhbak"
  assert_rc "tampered backup restore refused" 4
  assert_contains "tamper message" "$ERR" "authentication FAILED"
  assert_eq "key unchanged after tampered restore" "$phone_file_hash" \
    "$(sha256sum "$BH/key/bridgehop-release.p12" | awk '{print $1}')"
}

test_v2_published_refusal() {
  setup_env; make_template
  set_published v1.2.16 "$SIGNER_A" 190
  run_cmd --publish --yes --force --version v1.2.16
  assert_rc "V2 published overwrite refused even with --yes --force" 7
  assert_not_contains "V2: no workflow dispatched" "$FAKE/argv.log" "workflow run"
  assert_not_contains "V2: no secret uploaded" "$FAKE/argv.log" "secret set"
  assert_not_contains "V2: no release edit" "$FAKE/argv.log" "release edit"
}

test_key_protection() {
  # Published signer exists, phone has no key -> stop, create nothing.
  setup_env; make_template
  set_published v1.2.15 "$SIGNER_A" 190
  run_cmd --yes --version v1.2.16
  assert_rc "published signer + no phone key refused" 4
  if [ -e "$BH/key/bridgehop-release.p12" ]; then
    not_ok "no key created over published signer"
  else ok "no key created over published signer"; fi
  assert_not_contains "no secrets uploaded over published signer" \
    "$FAKE/argv.log" "secret set"
  # Signer check itself fails -> create nothing.
  setup_env; make_template; : >"$FAKE/release_list_fail"
  run_cmd --yes --version v1.2.16
  assert_rc "failed signer check creates nothing" 4
  if [ -e "$BH/key/bridgehop-release.p12" ]; then
    not_ok "no key created when signer check fails"
  else ok "no key created when signer check fails"; fi
  # Rotate needs the separate confirmation flag; --yes does not imply it.
  setup_env; make_template
  local cert; cert="$(install_phone_key seed-old old-pass)"
  set_published v1.2.15 "$cert" 190
  run_cmd --rotate --yes --reupload --version v1.2.16
  assert_rc "rotate with only --yes refused" 4
  assert_eq "old key intact after refused rotate" "$cert" \
    "$(keystore_cert_of "$BH/key/bridgehop-release.p12" old-pass)"
  FAKE_KEYTOOL_SEED=seed-new run_cmd --rotate --i-understand-key-change \
    --reupload --yes --version v1.2.16
  assert_rc "rotate with key-change flag" 0
  local new_cert; new_cert="$(keystore_cert_of "$BH/key/bridgehop-release.p12" "$(cat "$BH/key/keystore-password")")"
  if [ "$new_cert" != "$cert" ]; then ok "rotate changed signer"
  else not_ok "rotate changed signer"; fi
  if ls "$BH"/key/archive-*/bridgehop-release.p12 >/dev/null 2>&1; then
    ok "old key archived, never deleted"
  else not_ok "old key archived, never deleted"; fi
}

test_legacy_backup_and_resume() {
  setup_env
  # Craft a legacy plain AES-CBC (Salted__) backup of a key payload.
  local stage="$T/legacy"; mkdir -p "$stage/payload"
  BH_KS_PASS="legacy-pass" FAKE_KEYTOOL_SEED=seed-legacy \
    keytool -genkeypair -keystore "$stage/payload/bridgehop-release.p12" \
      -alias bridgehop >/dev/null
  printf 'legacy-pass' >"$stage/payload/keystore-password"
  printf 'bridgehop' >"$stage/payload/key-alias"
  local legacy_cert
  legacy_cert="$(sha256sum "$stage/payload/bridgehop-release.p12" | awk '{print $1}')"
  tar -czf "$T/legacy.tar.gz" -C "$stage" payload
  BACKUP_PASS="legacy-backup-pass" openssl enc -aes-256-cbc -pbkdf2 -salt \
    -pass env:BACKUP_PASS -in "$T/legacy.tar.gz" -out "$T/legacy.bhbak"
  BACKUP_PASS="legacy-backup-pass" run_cmd --restore "$T/legacy.bhbak"
  assert_rc "legacy AES-CBC backup restores (V6)" 0
  assert_eq "legacy restore installs the right key" "$legacy_cert" \
    "$(sha256sum "$BH/key/bridgehop-release.p12" | awk '{print $1}')"
  # Interrupted upload: state says pending, secrets absent -> resume uploads.
  printf 'step=key-created\nupload_pending=1\n' >"$BH/state"
  run_cmd --reupload --yes
  assert_rc "interrupted upload resumes" 0
  assert_eq "upload_pending cleared after resume" "0" "$(state_value upload_pending)"
  if [ -s "$FAKE/secret-values/ANDROID_KEYSTORE_BASE64" ]; then
    ok "secrets present after resume"
  else not_ok "secrets present after resume"; fi
}

test_v3_v4_binding() {
  # V3: --watch a run whose SHA does not match recorded binding -> refuse.
  setup_env
  printf 'run_sha=%s\nrun_ref=main\nrun_event=workflow_dispatch\n' \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" >"$BH/state"
  jq -n '{databaseId:55, headSha:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          headBranch:"main", event:"workflow_dispatch", status:"in_progress",
          conclusion:null, createdAt:"2026-01-01T00:00:00Z",
          workflowName:"Release", url:"https://example.invalid/runs/55",
          jobs:[]}' >"$FAKE/runs/55.json"
  run_cmd --watch 55
  assert_rc "V3 mismatched run not followed" 5
  assert_contains "V3 message" "$ERR" "not following a mismatched run"
  # V3: an active mismatched run is not adopted by the autopilot.
  setup_env; make_template
  jq -n '{databaseId:77, headSha:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          headBranch:"main", event:"workflow_dispatch", status:"in_progress",
          conclusion:null, createdAt:"2026-01-01T00:00:00Z",
          workflowName:"Release", url:"https://example.invalid/runs/77",
          jobs:[]}' >"$FAKE/runs/77.json"
  run_cmd --yes --version v1.2.16
  assert_rc "autopilot with foreign active run" 0
  assert_not_contains "V3 foreign run never viewed/watched" "$FAKE/argv.log" \
    "run view 77"
  if [ "$(state_value run_id)" != "77" ]; then ok "V3 own run recorded"
  else not_ok "V3 own run recorded"; fi
  # V4: release-asset fallback works when assets are version-bound…
  setup_env; make_template; printf '0\n' >"$FAKE/artifacts_enabled"
  run_cmd --yes --version v1.2.16
  assert_rc "V4 version-bound release assets accepted" 0
  assert_contains "V4 fallback binding noted" "$OUT" "name-bound"
  # …and refuses assets that are not bound to the version.
  setup_env
  make_apk "$FAKE/template-assets/bridgehop-android-universal.apk" "__SIGNER__"
  echo placeholder >"$FAKE/template-assets/SHA256SUMS"
  printf '0\n' >"$FAKE/artifacts_enabled"
  run_cmd --publish --yes --version v1.2.16
  assert_rc "V4 unbound asset refused" 6
  assert_not_contains "V4: nothing published" "$FAKE/argv.log" "release edit"
}

test_ci_failures() {
  # Failing commit checks refuse the build; --force overrides that only.
  setup_env; make_template; printf '2\n' >"$FAKE/checks_failed"
  printf 'failure\n' >"$FAKE/combined"
  run_cmd --yes --version v1.2.16
  assert_rc "failing commit checks refused" 5
  assert_not_contains "no dispatch on failing checks" "$FAKE/argv.log" "workflow run"
  run_cmd --yes --force --version v1.2.16
  assert_rc "--force builds despite failing checks" 0
  # Transient CI failure: re-run failed jobs once, then succeed.
  setup_env; make_template
  printf 'failure\n' >"$FAKE/run_conclusion"; printf '1\n' >"$FAKE/rerun_fixes"
  echo "The runner has received a shutdown signal: lost communication" \
    >"$FAKE/failed.log"
  run_cmd --yes --version v1.2.16
  assert_rc "transient failure self-heals via rerun" 0
  assert_contains "rerun attempted" "$FAKE/argv.log" "run rerun"
  # Non-transient failure: fix-request file, --open-issue files it, exit 5.
  setup_env; make_template
  printf 'failure\n' >"$FAKE/run_conclusion"
  echo "apksigner: signer certificate mismatch" >"$FAKE/failed.log"
  run_cmd --yes --open-issue --version v1.2.16
  assert_rc "CI failure exit" 5
  local req; req="$(find "$BH" -maxdepth 1 -name 'fix-request-*.md' -type f 2>/dev/null | sort | head -n1)"
  if [ -n "$req" ] && [ -f "$req" ]; then ok "fix-request file written"
  else not_ok "fix-request file written"; fi
  assert_contains "issue opened from fix-request" "$FAKE/argv.log" "issue create"
  assert_not_contains "fix-request has no GH_TOKEN" "$req" "$GH_TOKEN"
  # Attestation failure blocks verification/publish.
  setup_env; make_template; printf 'fail\n' >"$FAKE/attestation"
  run_cmd --publish --yes --version v1.2.16
  assert_rc "attestation failure blocks publish" 6
  assert_not_contains "no publish without attestation" "$FAKE/argv.log" "release edit"
}

test_bridges() {
  setup_env
  cat >"$T/bridges.txt" <<'BRIDGES'
obfs4 192.0.2.10:۴۴۳ cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0
obfs4 203.0.113.99:443 cert=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB iat-mode=0
dnstt 192.0.2.20:53 pubkey=CCCC
not a bridge line at all!!!
192.0.2.30:9001 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
BRIDGES
  BH_LANG=fa run_cmd --test-bridges "$T/bridges.txt"
  assert_rc "bridge test run" 0
  local working="$BH/bridges/working-bridges.txt"
  assert_contains "verified obfs4 in working file (digits normalized)" \
    "$working" "obfs4 192.0.2.10:443"
  assert_contains "verified vanilla in working file" "$working" "192.0.2.30:9001"
  assert_not_contains "dead bridge not in working file" "$working" "203.0.113.99"
  assert_not_contains "unsupported not in working file" "$working" "dnstt"
  assert_contains "Persian table header" "$OUT" "نتیجه"
  assert_contains "UNSUPPORTED labelled (not dead)" "$OUT" "UNSUPPORTED"
  assert_contains "INVALID_CONFIG labelled" "$OUT" "INVALID_CONFIG"
  local report="$BH/bridges/report.json"
  assert_not_contains "report redacts endpoints" "$report" "192.0.2.10"
  assert_not_contains "report redacts certs" "$report" "cert="
  assert_contains "report has VERIFIED verdict" "$report" '"VERIFIED"'
  assert_not_contains "bridge test uploads nothing" "$FAKE/argv.log" "secret"
  # --recheck >=10 min later in a new session -> STABLE (S5).
  local old_epoch=$(( $(date +%s) - 3600 ))
  printf 'obfs4 192.0.2.10:443 cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0\t%s\told-session\n' \
    "$old_epoch" >"$BH/bridges/verified.tsv"
  run_cmd --recheck
  assert_rc "recheck run" 0
  assert_contains "recheck marks STABLE" "$OUT" "STABLE"
}

# Field findings 2026-12-31 (owner's phone): binutils ships no readelf,
# tor/lyrebird absent, gh unauthenticated, git broken by libcrypto linkage.
test_field_findings() {
  # llvm-readelf fallback: doctor accepts it, alignment uses it.
  setup_env
  cat >"$STUBBIN/llvm-readelf" <<'FAKE_LLVM_READELF'
#!/usr/bin/env bash
echo "  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x001000 0x001000 R E 0x4000"
FAKE_LLVM_READELF
  chmod +x "$STUBBIN/llvm-readelf"
  BRIDGEHOP_READELF=llvm-readelf run_cmd --doctor
  assert_rc "doctor accepts llvm-readelf fallback" 0
  assert_contains "doctor names llvm-readelf" "$OUT" "ok      llvm-readelf"
  rm "$STUBBIN/zipalign"
  make_apk "$T/align.apk" "$SIGNER_A"
  printf '%s' "$SIGNER_A" >"$FAKE/variable.txt"
  BRIDGEHOP_READELF=llvm-readelf BRIDGEHOP_EXPECT_CERT="$SIGNER_A" \
    run_cmd --verify "$T/align.apk"
  assert_rc "alignment verified via llvm-readelf" 0
  assert_contains "alignment names llvm-readelf" "$OUT" "via llvm-readelf"
  BRIDGEHOP_READELF=no-such-readelf run_cmd --doctor
  assert_rc "doctor missing readelf/llvm-readelf" 3
  assert_contains "doctor readelf fix is pkg llvm" "$OUT" \
    "fix: pkg install -y llvm"

  # tor/lyrebird absent: doctor prints the exact install command.
  setup_env; rm "$STUBBIN/tor" "$STUBBIN/lyrebird"
  run_cmd --doctor
  assert_contains "doctor tor/lyrebird exact fix" "$OUT" \
    "fix: pkg install -y tor lyrebird"

  # Broken git linkage: doctor names it and prints exact repair commands.
  setup_env
  printf '#!/usr/bin/env bash\necho "CANNOT LINK EXECUTABLE git: library libcrypto.so.4 not found" >&2\nexit 127\n' \
    >"$STUBBIN/git"; chmod +x "$STUBBIN/git"
  run_cmd --doctor
  assert_rc "doctor broken git" 3
  assert_contains "doctor names broken git" "$OUT" "BROKEN git"
  assert_contains "doctor repair upgrade" "$OUT" "pkg upgrade -y"
  assert_contains "doctor repair reinstall" "$OUT" \
    "pkg install --reinstall -y openssl git"
  assert_contains "doctor repair mirror" "$OUT" "termux-change-repo"

  # Bootstrap auto-repairs broken git and installs tor+lyrebird for
  # --test-bridges (fake pkg restores the stub binaries).
  setup_env
  mkdir -p "$T/saved"; cp "$STUBBIN/tor" "$STUBBIN/lyrebird" "$T/saved/"
  rm "$STUBBIN/tor" "$STUBBIN/lyrebird"
  printf '#!/usr/bin/env bash\nexit 127\n' >"$STUBBIN/git"; chmod +x "$STUBBIN/git"
  cat >"$STUBBIN/pkg" <<'FAKE_PKG'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_GH_DIR/pkg.log"
case "$*" in
  *"--reinstall"*)
    printf '#!/usr/bin/env bash\n[ "$1" = --version ] && { echo "git version 2.0"; exit 0; }\nexit 1\n' \
      >"$BH_TEST_STUBBIN/git"; chmod +x "$BH_TEST_STUBBIN/git" ;;
  "install -y tor") cp "$BH_TEST_SAVED/tor" "$BH_TEST_STUBBIN/tor" ;;
  "install -y lyrebird") cp "$BH_TEST_SAVED/lyrebird" "$BH_TEST_STUBBIN/lyrebird" ;;
esac
exit 0
FAKE_PKG
  chmod +x "$STUBBIN/pkg"; : >"$FAKE/pkg.log"
  printf 'obfs4 192.0.2.10:443 cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0\n' \
    >"$T/one-bridge.txt"
  BH_TEST_STUBBIN="$STUBBIN" BH_TEST_SAVED="$T/saved" \
  PREFIX=/data/data/com.termux/files/usr BRIDGEHOP_SKIP_BOOTSTRAP=0 \
    run_cmd --test-bridges "$T/one-bridge.txt"
  assert_rc "bootstrap repair + bridge install run" 0
  assert_contains "linkage auto-repaired" "$OUT" "linkage repaired"
  assert_contains "bridge VERIFIED after bootstrap install" "$OUT" "VERIFIED"
  assert_contains "pkg reinstall attempted" "$FAKE/pkg.log" \
    "install --reinstall -y openssl git"
  assert_contains "pkg tor installed" "$FAKE/pkg.log" "install -y tor"
  assert_contains "pkg lyrebird installed" "$FAKE/pkg.log" "install -y lyrebird"

  # lyrebird package unavailable -> obfs4proxy fallback candidate (obfs4).
  setup_env
  mkdir -p "$T/saved"; cp "$STUBBIN/lyrebird" "$T/saved/obfs4proxy"
  rm "$STUBBIN/lyrebird"
  cat >"$STUBBIN/pkg" <<'FAKE_PKG2'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_GH_DIR/pkg.log"
case "$*" in
  "install -y lyrebird") echo "Unable to locate package lyrebird" >&2; exit 1 ;;
  "install -y obfs4proxy") cp "$BH_TEST_SAVED/obfs4proxy" "$BH_TEST_STUBBIN/obfs4proxy" ;;
esac
exit 0
FAKE_PKG2
  chmod +x "$STUBBIN/pkg"; : >"$FAKE/pkg.log"
  printf 'obfs4 192.0.2.10:443 cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0\n' \
    >"$T/one-bridge.txt"
  BH_TEST_STUBBIN="$STUBBIN" BH_TEST_SAVED="$T/saved" \
  PREFIX=/data/data/com.termux/files/usr BRIDGEHOP_SKIP_BOOTSTRAP=0 \
    run_cmd --test-bridges "$T/one-bridge.txt"
  assert_rc "obfs4proxy fallback run" 0
  assert_contains "obfs4proxy fallback labelled" "$OUT" "obfs4proxy fallback"
  assert_contains "obfs4 VERIFIED via fallback" "$OUT" "VERIFIED"

  # Login guidance: doctor + non-tty login name the device page and the
  # resume path; no token is ever asked for in the terminal.
  setup_env; : >"$FAKE/auth_fail"
  run_cmd --doctor
  assert_rc "doctor unauthenticated" 3
  assert_contains "doctor login device URL" "$OUT" \
    "https://github.com/login/device"
  GH_TOKEN="" run_cmd --watch 55
  assert_rc "non-tty login refused with guidance" 3
  assert_contains "login guidance device URL" "$OUT" \
    "https://github.com/login/device"
  assert_contains "login guidance no token paste" "$OUT" \
    "do NOT paste any token"
  # Ctrl-C during device login: clean exit 130 with resume hint (tty only).
  if script -qec 'true' /dev/null >/dev/null 2>&1; then
    setup_env; : >"$FAKE/auth_fail"; : >"$FAKE/auth_login_interrupt"
    OUT="$T/out.txt"; ERR="$T/err.txt"
    ( unset GH_TOKEN
      script -qec "bash '$AUTOPILOT' --watch 55" /dev/null ) \
      >"$OUT" 2>"$ERR" </dev/null
    RC=$?
    assert_rc "Ctrl-C during login exits 130" 130
    assert_contains "Ctrl-C resume hint" "$OUT" "re-run the same command"
  fi
}

main() {
  test_basics
  test_verify_apk
  test_happy_publish
  test_v2_published_refusal
  test_key_protection
  test_legacy_backup_and_resume
  test_v3_v4_binding
  test_ci_failures
  test_bridges
  test_field_findings
  printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
  [ "$FAIL" = 0 ] || { printf 'failed:%s\n' "$FAILED_NAMES"; exit 1; }
}
main "$@"
