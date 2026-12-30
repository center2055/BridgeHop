#!/usr/bin/env bash
# check-alignment.sh — 16 KB ELF page-alignment check (SPEC K7).
#
# Usage: check-alignment.sh <file-or-directory>...
#   Files are checked directly. Directories are scanned recursively
#   for *.so plus the Tor Expert Bundle executable names (libTor.so,
#   lyrebird, conjure-client, tor) — Android native libs must be
#   named lib*.so, but the bundle ships PT clients without that name
#   until packaging renames them (see scripts/packaging/README.md).
#
# A file passes iff it is an ELF object and every PT_LOAD segment has
# p_align >= 16384 and p_vaddr ≡ p_offset (mod 16384), which is what
# a 16 KB-page Android device needs to mmap it. This is an ELF-level
# check only; APK zip alignment (zipalign -c -P 16) and on-device
# loading remain separate gates.
#
# Exit codes: 0 all pass · 2 usage · 3 UNVERIFIED (readelf absent or
#             nothing to check) · 5 at least one file fails
set -euo pipefail

readonly EX_USAGE=2 EX_UNVERIFIED=3 EX_FAIL=5
readonly PAGE=16384

[ "$#" -ge 1 ] || { printf 'usage: check-alignment.sh <file-or-directory>...\n' >&2; exit "$EX_USAGE"; }

if ! command -v readelf >/dev/null 2>&1; then
  printf 'check-alignment: UNVERIFIED — readelf not found, cannot check 16 KB alignment\n' >&2
  exit "$EX_UNVERIFIED"
fi

files=()
for arg in "$@"; do
  if [ -f "$arg" ]; then
    files+=("$arg")
  elif [ -d "$arg" ]; then
    while IFS= read -r -d '' found; do
      files+=("$found")
    done < <(find "$arg" -type f \( -name '*.so' -o -name 'lyrebird' \
      -o -name 'conjure-client' -o -name 'tor' \) -print0 | sort -z)
  else
    printf 'check-alignment: FAIL %s (not a file or directory)\n' "$arg" >&2
    exit "$EX_FAIL"
  fi
done

if [ "${#files[@]}" -eq 0 ]; then
  printf 'check-alignment: UNVERIFIED — no ELF candidates found\n' >&2
  exit "$EX_UNVERIFIED"
fi

failures=0
for file in "${files[@]}"; do
  # ELF magic check without executing anything.
  magic="$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')"
  if [ "$magic" != "7f454c46" ]; then
    printf 'check-alignment: FAIL %s (not an ELF file)\n' "$file" >&2
    failures=$((failures + 1))
    continue
  fi
  # readelf -lW LOAD line fields:
  #   LOAD offset vaddr paddr filesz memsz flags... align
  # flags may be one or two tokens (e.g. "R E" / "RW"), so align is
  # always the last field; offset/vaddr are fields 2/3. Parsed in
  # bash (no gawk-only strtonum) so any POSIX-ish awk absence is fine.
  loads=0
  bad=""
  while read -r kind offset vaddr _rest; do
    [ "$kind" = "LOAD" ] || continue
    loads=$((loads + 1))
    align_hex="${_rest##* }"
    align=$((align_hex))
    if [ "$align" -lt "$PAGE" ]; then
      bad="$bad align=$align_hex"
    fi
    if [ $(( (vaddr - offset) % PAGE )) -ne 0 ]; then
      bad="$bad vaddr/offset-misaligned"
    fi
  done < <(readelf -lW "$file" 2>/dev/null)
  if [ "$loads" -eq 0 ]; then
    verdict="FAIL no PT_LOAD segments"
  elif [ -n "$bad" ]; then
    verdict="FAIL$bad"
  else
    verdict="OK loads=$loads"
  fi
  case "$verdict" in
    OK*) printf 'check-alignment: OK %s (%s, 16 KB)\n' "$file" "${verdict#OK }" ;;
    *)
      printf 'check-alignment: FAIL %s (%s)\n' "$file" "${verdict#FAIL }" >&2
      failures=$((failures + 1))
      ;;
  esac
done

if [ "$failures" -gt 0 ]; then
  printf 'check-alignment: %d file(s) FAILED 16 KB alignment\n' "$failures" >&2
  exit "$EX_FAIL"
fi
printf 'check-alignment: all %d file(s) pass 16 KB ELF alignment (device loading still UNVERIFIED)\n' "${#files[@]}"
