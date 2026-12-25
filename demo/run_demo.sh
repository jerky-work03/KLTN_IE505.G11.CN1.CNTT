#!/usr/bin/env bash
# Demo kltn scan (T66). Usage: demo/run_demo.sh ARCHIVE | demo/run_demo.sh --saved
# ARCHIVE is the Datadog ZIP of npm:advanced-korean-search@1.0.1; use it on the isolated VM only.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src PYTHONIOENCODING=utf-8
PYTHON=${PYTHON:-python3}
LOCK=demo/project/package-lock.json
SPEC=npm:advanced-korean-search@1.0.1
SHA256=9ef965a95a817f504a954e5b0825989846c61e562521df7e45354c42598637bd

step() {
  printf '\n=== %s ===\n' "$1"
  if [ -t 0 ]; then read -rp "[Enter] " _; fi
}

run() {  # run EXPECTED_EXIT_CODE ARGS...
  local expected=$1 code
  shift
  printf '$ kltn scan %s\n\n' "${*//"$archive"/"${archive##*/}"}"
  "$PYTHON" -m kltn scan "$@"
  code=$?
  printf '\nExit code: %s (expected %s)\n' "$code" "$expected"
  [ "$code" -eq "$expected" ] || failed=1
}

if [ "${1:-}" = "--saved" ]; then
  cat demo/saved/scan.txt
  exit 0
fi
archive=${1:?usage: demo/run_demo.sh ARCHIVE | --saved}
[ -f "$archive" ] || { echo "No such file: $archive" >&2; exit 2; }
echo "$SHA256  $archive" | sha256sum --check --status || { echo "Not the expected archive." >&2; exit 2; }
[ -n "${GEMINI_API_KEY:-}" ] || { echo "Set GEMINI_API_KEY, or use --saved." >&2; exit 2; }
failed=0

step "1. The project"
cat demo/project/package.json

step "2. Registry only: the removed package cannot be checked, so the scan does not pass"
run 2 "$LOCK" --no-llm

step "3. ML only, with the archived copy: suspicious, but no verdict"
run 2 "$LOCK" --no-llm --archive "$SPEC=$archive"

step "4. Full pipeline: the LLM reads only what the ML step could not clear"
run 1 "$LOCK" --archive "$SPEC=$archive"

[ "$failed" -eq 0 ] || { echo "The demo did not go as expected." >&2; exit 1; }
