#!/usr/bin/env bash
# Inject a release signing config (and the release version) into the
# Tauri-generated Android Gradle script.
#
# `tauri android init` regenerates `src-tauri/gen/android` on every CI run,
# and its `app/build.gradle.kts` has no release `signingConfig`. This patches
# it to read the keystore from `keystore.properties` (written separately from
# CI secrets, owner-only, deleted after the build), so
# `tauri android build --apk` produces a signed, install-ready release APK.
#
# Required environment:
#   BH_VERSION_NAME  Release version, plain X.Y.Z (e.g. 1.2.15). Written to
#                    versionName. Derived from the git tag / workflow input
#                    by release.yml; never hard-coded here.
#   BH_VERSION_CODE  Strictly increasing integer written to versionCode.
#                    release.yml derives it as major*1000000 + minor*1000 +
#                    patch, so a higher version always has a higher code.
# Optional environment:
#   BH_GRADLE_FILE   Override the Gradle file path (used by local tests).
#
# Idempotent: running it twice with the same environment is a no-op, and
# re-running with a newer version updates versionCode/versionName in place.
set -euo pipefail

gradle_file="${BH_GRADLE_FILE:-src-tauri/gen/android/app/build.gradle.kts}"

if [ ! -f "$gradle_file" ]; then
  echo "error: not found: $gradle_file (did \`tauri android init\` run?)" >&2
  exit 1
fi
if [ -z "${BH_VERSION_NAME:-}" ]; then
  echo "error: BH_VERSION_NAME is not set (expected plain X.Y.Z, e.g. 1.2.15)" >&2
  exit 1
fi
if [ -z "${BH_VERSION_CODE:-}" ]; then
  echo "error: BH_VERSION_CODE is not set (expected major*1000000+minor*1000+patch)" >&2
  exit 1
fi
if ! [[ "$BH_VERSION_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: BH_VERSION_NAME '$BH_VERSION_NAME' is not plain X.Y.Z" >&2
  exit 1
fi
if ! [[ "$BH_VERSION_CODE" =~ ^[0-9]+$ ]]; then
  echo "error: BH_VERSION_CODE '$BH_VERSION_CODE' is not a non-negative integer" >&2
  exit 1
fi
# Android requires 1 <= versionCode <= 2100000000.
if [ "$BH_VERSION_CODE" -lt 1 ] || [ "$BH_VERSION_CODE" -gt 2100000000 ]; then
  echo "error: BH_VERSION_CODE '$BH_VERSION_CODE' is outside 1..2100000000" >&2
  exit 1
fi

tmp="$(mktemp "${gradle_file}.tmp.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

# 1. Ensure the imports the signing block needs are present.
{
  grep -q '^import java\.io\.FileInputStream$' "$gradle_file" ||
    echo 'import java.io.FileInputStream'
  grep -q '^import java\.util\.Properties$' "$gradle_file" ||
    echo 'import java.util.Properties'
  cat "$gradle_file"
} >"$tmp"
cat "$tmp" >"$gradle_file"

# 2. Add the signingConfigs block at the top of the android { } block.
if ! grep -q 'signingConfigs {' "$gradle_file"; then
  BH_SIGNING_BLOCK="$(
    cat <<'EOF'
    signingConfigs {
        create("release") {
            val kpFile = rootProject.file("keystore.properties")
            val kp = Properties()
            if (kpFile.exists()) { kp.load(FileInputStream(kpFile)) }
            keyAlias = kp["keyAlias"] as String
            keyPassword = kp["password"] as String
            storeFile = file(kp["storeFile"] as String)
            storePassword = kp["password"] as String
        }
    }
EOF
  )"
  export BH_SIGNING_BLOCK
  if ! awk '
    /^[[:space:]]*android[[:space:]]*\{/ && !done {
      print
      print ENVIRON["BH_SIGNING_BLOCK"]
      done = 1
      next
    }
    { print }
    END { exit(done ? 0 : 1) }
  ' "$gradle_file" >"$tmp"; then
    echo "error: could not find the \`android {\` block to insert signingConfigs" >&2
    exit 1
  fi
  cat "$tmp" >"$gradle_file"
fi

# 3. Attach the release signingConfig to the release build type.
if ! grep -q 'signingConfig = signingConfigs.getByName("release")' "$gradle_file"; then
  if ! awk '
    /getByName\("release"\)[[:space:]]*\{/ && !done {
      print
      print "            signingConfig = signingConfigs.getByName(\"release\")"
      done = 1
      next
    }
    { print }
    END { exit(done ? 0 : 1) }
  ' "$gradle_file" >"$tmp"; then
    echo "error: could not find the buildTypes \`getByName(\"release\")\` block" >&2
    exit 1
  fi
  cat "$tmp" >"$gradle_file"
fi

# 4. Set versionCode / versionName in defaultConfig. Replace the existing
#    assignments when present (the Tauri template has both); otherwise insert
#    them right after the applicationId line. Re-running with a newer version
#    therefore updates the values instead of duplicating them.
export BH_VERSION_CODE BH_VERSION_NAME
awk '
  /^[[:space:]]*versionCode[[:space:]]*=/ && !code_done {
    sub(/versionCode[[:space:]]*=.*/, "versionCode = " ENVIRON["BH_VERSION_CODE"])
    code_done = 1
  }
  /^[[:space:]]*versionName[[:space:]]*=/ && !name_done {
    sub(/versionName[[:space:]]*=.*/, "versionName = \"" ENVIRON["BH_VERSION_NAME"] "\"")
    name_done = 1
  }
  { print }
' "$gradle_file" >"$tmp"
cat "$tmp" >"$gradle_file"

insert_after_application_id() {
  # $1 = line to insert (already indented)
  BH_INSERT_LINE="$1" awk '
    /^[[:space:]]*applicationId[[:space:]]*=/ && !done {
      print
      print ENVIRON["BH_INSERT_LINE"]
      done = 1
      next
    }
    { print }
    END { exit(done ? 0 : 1) }
  ' "$gradle_file" >"$tmp" || {
    echo "error: could not find the \`applicationId =\` line to insert version fields" >&2
    exit 1
  }
  cat "$tmp" >"$gradle_file"
}

grep -Eq "^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*${BH_VERSION_CODE}[[:space:]]*$" "$gradle_file" ||
  insert_after_application_id "        versionCode = ${BH_VERSION_CODE}"
grep -Eq "^[[:space:]]*versionName[[:space:]]*=[[:space:]]*\"${BH_VERSION_NAME}\"[[:space:]]*$" "$gradle_file" ||
  insert_after_application_id "        versionName = \"${BH_VERSION_NAME}\""

# 5. Verify the final state; fail loudly rather than build a mis-signed or
#    mis-versioned APK.
grep -q 'signingConfigs {' "$gradle_file" || {
  echo "error: signingConfigs block missing after patch" >&2
  exit 1
}
grep -q 'signingConfig = signingConfigs.getByName("release")' "$gradle_file" || {
  echo "error: release signingConfig not attached after patch" >&2
  exit 1
}
grep -Eq "^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*${BH_VERSION_CODE}[[:space:]]*$" "$gradle_file" || {
  echo "error: versionCode ${BH_VERSION_CODE} not present after patch" >&2
  exit 1
}
grep -Eq "^[[:space:]]*versionName[[:space:]]*=[[:space:]]*\"${BH_VERSION_NAME}\"[[:space:]]*$" "$gradle_file" || {
  echo "error: versionName ${BH_VERSION_NAME} not present after patch" >&2
  exit 1
}

echo "patched $gradle_file for release signing (versionName=${BH_VERSION_NAME} versionCode=${BH_VERSION_CODE})"
