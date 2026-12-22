#!/usr/bin/env bash
# Run every security scan on our own repository and print the summaries.
# Usage: tools/security/run-all.sh [out-dir]   (default: $TMPDIR/cvecatcher-security). Not part of CI (network).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-${TMPDIR:-/tmp}/cvecatcher-security}"
mkdir -p "$OUT"
status=0
echo "== secrets scan (git history)";  node "$HERE/secrets-scan.mjs" --json "$OUT/secrets.json" || status=1
echo "== dependency audit (cvecatcher on our lockfile)"; "$HERE/dependency-audit.sh" "$OUT"; rc=$?; [[ $rc -eq 0 ]] || status=1
echo "== static analysis (semgrep community rules)"; "$HERE/static-analysis.sh" "$OUT" || status=1
echo "results in $OUT"
exit $status
