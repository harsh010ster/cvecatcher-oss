#!/usr/bin/env bash
# Checks the local stack (start it first with deploy/local/up.sh):
#   1. every service is running and healthy, and every URL answers on localhost
#   2. e-mail works: a sign-in link reaches Mailpit and signs in through the web app
#   3. memory use of the whole stack
# Prints PASS/FAIL lines; exit code 0 only when nothing failed.
#   deploy/local/smoke.sh
source "$(dirname "$0")/lib.sh"
require_docker
export_runtime_env
[ -f .env ] || die "no deploy/local/.env yet: run deploy/local/up.sh first."
command -v curl >/dev/null 2>&1 || die "curl is missing."

failed=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failed=1; }

# ---- 1. services and URLs
services="mailpit postgres temporal temporal-ui worker api web webhook-bridge edge"
for s in $services; do
  state=$(docker compose ps --format '{{.State}} {{.Health}}' "$s" 2>/dev/null | head -n 1)
  case "$state" in
    "running healthy") pass "$s is running and healthy" ;;
    "") fail "$s is not running (deploy/local/up.sh)" ;;
    *) fail "$s: $state (docker compose logs $s)" ;;
  esac
done
for s in certs migrate; do
  code=$(docker compose ps -a --format '{{.ExitCode}}' "$s" 2>/dev/null | head -n 1)
  if [ "$code" = "0" ]; then pass "$s finished"; else fail "$s did not finish cleanly (exit ${code:-?}; docker compose logs $s)"; fi
done

check_url() { # name url [expected-code]
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$2" || true)
  if [ "$code" = "${3:-200}" ]; then pass "$1 answers at $2"; else fail "$1: $2 answered ${code:-nothing} (expected ${3:-200})"; fi
}
check_url "web app" "$APP_URL/"
check_url "web app health" "$APP_URL/readyz"
check_url "API" "$API_URL/readyz"
check_url "webhooks" "$HOOKS_URL/healthz"
check_url "Mailpit" "$MAILPIT_URL/readyz"
check_url "Temporal UI" "$TEMPORAL_UI_URL/"
if docker compose exec -T worker node -e "fetch('http://127.0.0.1:8080/readyz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; then
  pass "worker is ready (internal /readyz)"
else
  fail "worker /readyz is not ready (docker compose logs worker)"
fi

# ---- memory: the stack's containers, in MiB
stack_mem() {
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $(docker compose ps -q) 2>/dev/null | awk '
    { split($2, a, "/"); v = a[1]; n = v + 0;
      if (v ~ /GiB/) n *= 1024; else if (v ~ /KiB/) n /= 1024; else if (v ~ /[0-9]B$/ && v !~ /[KMG]iB/) n /= 1048576;
      t += n }
    END { printf "%d", t }'
}
idle=$(stack_mem)
printf 'INFO  memory of the stack when idle: %s MiB\n' "$idle"
printf 'INFO  per container (idle):\n'
docker stats --no-stream --format '        {{.Name}}  {{.MemUsage}}' $(docker compose ps -q) 2>/dev/null | sed 's/cvecatcher-local-//'

# ---- 2. sign-in by e-mail link (inside the stack)
if ! docker compose exec -T web node --input-type=module - < "$LOCAL_DIR/smoke.mjs"; then
  failed=1
fi

echo
if [ "$failed" = 0 ]; then echo "SMOKE PASSED"; else echo "SMOKE FAILED (see the FAIL lines above)"; exit 1; fi
