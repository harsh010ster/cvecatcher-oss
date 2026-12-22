#!/usr/bin/env bash
# Audit OUR OWN dependencies with cvecatcher itself (dogfooding the CLI on our pnpm lockfile).
# Usage: tools/security/dependency-audit.sh [out-dir]   (default: $TMPDIR/cvecatcher-security, outside the repo)
# Copies only the manifests (pnpm-lock.yaml, pnpm-workspace.yaml, every package.json) into a scratch folder and scans
# that, so the report covers exactly what pnpm installs, not test fixtures or golden corpora checked into the repo.
# Network: OSV/KEV/EPSS advisory downloads (public data, cached in $OUT/advisories) and registry metadata for
# transitive resolution. Our code is never uploaded anywhere. Exit: 0 report written, 4 a high+ finding remains.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-${TMPDIR:-/tmp}/cvecatcher-security}"
FAIL_ON="${VC_AUDIT_FAIL_ON:-high}"
SRC="$OUT/manifests"
rm -rf "$SRC"
mkdir -p "$SRC" "$OUT/advisories"
cd "$ROOT"
cp pnpm-lock.yaml pnpm-workspace.yaml package.json "$SRC/"
git ls-files '*package.json' | grep -v -E '(^|/)(test|tests|fixtures|golden[^/]*)/' | while read -r f; do
  mkdir -p "$SRC/$(dirname "$f")"
  cp "$f" "$SRC/$f"
done
set +e
pnpm --silent --filter @cvecatcher/cli exec tsx src/main.ts scan "$SRC" --name cvecatcher/cvecatcher \
  --db "$OUT/advisories" --out "$OUT/dependency-audit" --env prod --internet-facing --inventory readers --fail-on "$FAIL_ON"
rc=$?
set -e
if [[ $rc -ne 0 && $rc -ne 4 ]]; then echo "cvecatcher scan failed (exit $rc)" >&2; exit $rc; fi
node "$ROOT/tools/security/summarise.mjs" audit "$OUT/dependency-audit.json"
exit $rc
