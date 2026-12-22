#!/usr/bin/env bash
# Static analysis of OUR OWN source with Semgrep community rules (pinned engine version).
# Usage: tools/security/static-analysis.sh [out-dir]   (default: $TMPDIR/cvecatcher-security, outside the repo)
# Needs python3 + network to pypi.org and semgrep.dev (rule registry). Nothing is sent but rule downloads:
# --metrics=off, no login, no upload of findings or code.
set -euo pipefail
SEMGREP_VERSION="1.187.0"
# Community rulesets (Semgrep Registry). Pinned by name; the registry content can change, so the run records the
# rule count and the summary below lists the rules that fired.
CONFIGS=(p/typescript p/javascript p/nodejs p/expressjs p/secrets p/owasp-top-ten p/jwt p/xss p/sql-injection)

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-${TMPDIR:-/tmp}/cvecatcher-security}"
VENV="${SEMGREP_VENV:-${XDG_CACHE_HOME:-$HOME/.cache}/cvecatcher-semgrep-$SEMGREP_VERSION}"
mkdir -p "$OUT"

if [[ ! -x "$VENV/bin/semgrep" ]]; then
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet "semgrep==$SEMGREP_VERSION"
fi
got="$("$VENV/bin/semgrep" --version | tail -1)"
[[ "$got" == "$SEMGREP_VERSION" ]] || { echo "semgrep $got != pinned $SEMGREP_VERSION" >&2; exit 1; }

args=()
for c in "${CONFIGS[@]}"; do args+=(--config "$c"); done
cd "$ROOT"
# Product code only: tests, fixtures and golden corpora hold deliberately hostile or fake-secret content.
set +e
"$VENV/bin/semgrep" scan "${args[@]}" --metrics=off --disable-version-check --json --output "$OUT/semgrep.json" \
  --exclude 'test' --exclude 'tests' --exclude '**/fixtures/**' --exclude '**/golden*/**' --exclude 'node_modules' \
  --exclude 'docs' --exclude '*.test.ts' --exclude '*.test.mjs' \
  apps packages products tools deploy
rc=$?
set -e
# semgrep exits 0 (no findings) or 1 (findings); anything else is a tool failure.
if [[ $rc -gt 1 ]]; then echo "semgrep failed (exit $rc)" >&2; exit $rc; fi
node "$ROOT/tools/security/summarise.mjs" semgrep "$OUT/semgrep.json"
