#!/bin/bash
# End-to-end test of deploy/prod on a real Docker daemon (NOT hermetic: needs Docker and, for the app images,
# network). What it proves:
#   1. the whole stack starts from a fresh .env and every service reports healthy
#   2. Caddy routes app./api./hooks. and /status (local CA instead of Let's Encrypt)
#   3. the status page reports every check
#   4. a backup is written, encrypted, uploaded to S3 (SeaweedFS), and advisory data is left out
#   5. the stack is destroyed (all volumes but S3), recreated empty, and the backup restored from S3: the data is back
#   Also: migrate exits 0 before the apps; worker, api and webhook-bridge log in as vc_worker, vc_api, vc_bridge
#   (no superuser, no BYPASSRLS)
#
#   deploy/docker/tests/prod-stack.sh            # uses images cvecatcher-*:${VC_IMAGE_TAG:-local}, builds missing ones
#   KEEP=1 deploy/docker/tests/prod-stack.sh     # leave the stack running afterwards
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
prod=$(cd "$here/../../prod" && pwd)
work=$(mktemp -d)
export COMPOSE_PROJECT_NAME=vc-prodtest
export CADDYFILE_TEST="$work/Caddyfile"
cleanup() {
  if [[ -z "${KEEP:-}" ]]; then dc down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "$work"; fi
}
trap cleanup EXIT
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; exit 1; }

# A fresh .env the way an operator makes one: init-env.sh on a copy of deploy/prod, then the required settings.
cp -r "$prod" "$work/prod"
rm -f "$work/prod/.env" "$work/prod/tenant-routing.json"
(cd "$work/prod" && ./scripts/init-env.sh >/dev/null)
age-keygen -o "$work/identity.txt" 2>"$work/age.pub"
recipient=$(sed -n 's/^Public key: //p' "$work/age.pub")
set_env() { sed -i "s|^$1=.*|$1=$2|" "$work/prod/.env"; }
set_env VC_DOMAIN example.test
set_env ACME_EMAIL ops@example.test
set_env VC_TENANT_ID t-prodtest
set_env VC_ENTITLEMENTS '[{"product":"detect"}]'
set_env VC_HOSTED 0
set_env VC_OIDC_ISSUER https://accounts.google.com
set_env VC_OIDC_AUDIENCE cvecatcher-test
set_env VC_IMAGE_TAG "${VC_IMAGE_TAG:-local}"
set_env BACKUP_AGE_RECIPIENT "$recipient"
set_env BACKUP_S3_PROVIDER Other
set_env BACKUP_S3_ENDPOINT http://s3:9000
set_env BACKUP_S3_BUCKET vc-backups
set_env BACKUP_S3_ACCESS_KEY_ID vc-test-backup
set_env BACKUP_S3_SECRET_ACCESS_KEY vc-test-backup-secret
grep -q '^VC_KMS_LOCAL_MASTER_KEY=.\{40,\}' "$work/prod/.env" || fail "init-env.sh did not generate the master key"
pass "init-env.sh generated the secrets"
# Caddy: issue certificates from its own local CA (no ACME in a test).
sed 's|^{$|{\n\tlocal_certs|' "$prod/Caddyfile" > "$CADDYFILE_TEST"

cp "$here/prod/test.override.yml" "$here/prod/s3.json" "$work/prod/"
export COMPOSE_FILE="$work/prod/docker-compose.yml:$work/prod/test.override.yml" # also for deploy/prod/scripts
dc() { docker compose --project-directory "$work/prod" "$@"; }
dc config -q
pass "docker compose config"

for img in worker api web webhook-bridge backup; do
  docker image inspect "cvecatcher-$img:${VC_IMAGE_TAG:-local}" >/dev/null 2>&1 || dc build "$img"
done

start=$(date +%s)
dc up -d --no-build --wait --wait-timeout 900 || { dc ps; dc logs --tail 80; fail "stack did not become healthy"; }
bk() { dc exec -T backup bash -c "source /usr/local/bin/vc/lib.sh; $1"; }
bk "rclone mkdir remote:vc-backups"
pass "stack healthy after $(( $(date +%s) - start )) s"
dc ps --format '{{.Service}} {{.Health}}' | sort
unhealthy=$(dc ps --format '{{.Service}} {{.Health}}' | awk 'NF == 2 && $2 != "healthy"' || true)
[[ -z "$unhealthy" ]] || fail "not healthy: $unhealthy"

# Least privilege.
[[ "$(docker inspect -f '{{.State.ExitCode}}' "$(dc ps -a -q migrate)")" == 0 ]] || { dc logs migrate; fail "migrate did not exit 0"; }
login() { dc exec -T "$1" node -e 'console.log(new URL(process.env.DATABASE_URL).username)'; } # user name only, never the URL
for pair in worker:vc_worker api:vc_api webhook-bridge:vc_bridge; do
  [[ "$(login "${pair%%:*}")" == "${pair#*:}" ]] || fail "${pair%%:*} does not log in as ${pair#*:}"
done
privileged=$(dc exec -T postgres psql -U cvecatcher -d cvecatcher -Atc "SELECT count(*) FROM pg_roles WHERE rolname IN ('vc_api','vc_worker','vc_bridge') AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)")
[[ "$privileged" == 0 ]] || fail "an app login is privileged"
pass "migrate exited 0; apps log in as vc_worker, vc_api, vc_bridge (no superuser, no BYPASSRLS)"

# Caddy routing, through TLS with the local CA (curl from a throwaway container on the edge network).
net="${COMPOSE_PROJECT_NAME}_edge"
caddy_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$(dc ps -q caddy)")
probe() { docker run --rm --network "$net" curlimages/curl:8.10.1 -sk -o /dev/null -w '%{http_code}' --resolve "$1:443:$caddy_ip" "https://$1$2"; }
[[ "$(probe app.example.test /healthz)" == 200 ]] || fail "app.example.test/healthz"
[[ "$(probe api.example.test /healthz)" == 200 ]] || fail "api.example.test/healthz"
[[ "$(probe hooks.example.test /healthz)" == 200 ]] || fail "hooks.example.test/healthz"
[[ "$(probe app.example.test /status)" == 200 ]] || fail "app.example.test/status"
pass "Caddy serves app., api., hooks. and /status over TLS"

status_json() { docker run --rm --network "$net" curlimages/curl:8.10.1 -sk --resolve "app.example.test:443:$caddy_ip" https://app.example.test/status/json; }
sleep 35 # one status poll interval after every service is healthy
st=$(status_json); echo "$st"
for svc in app api webhooks scans; do
  grep -q "\"name\":\"$svc\",\"ok\":true" <<<"$st" || fail "status page: $svc not ok"
done
grep -q '"backup":{"ok":false' <<<"$st" || fail "status page should report the missing backup"
pass "status page: every service up, missing backup reported (degraded)"

# Seed data to prove the round trip: a tenant row (kept) and an advisory row (left out of backups by design).
psql_() { dc exec -T postgres psql -U cvecatcher -d cvecatcher -v ON_ERROR_STOP=1 -Atc "$1"; }
psql_ "INSERT INTO tenants (id, name, region, retention) VALUES ('t-restore-proof', 'restore proof', 'eu', '{}') ON CONFLICT DO NOTHING" >/dev/null
psql_ "INSERT INTO advisory.advisories (id, body, modified) VALUES ('TEST-RESTORE-PROOF', '{}', now()) ON CONFLICT DO NOTHING" >/dev/null
tenants_before=$(psql_ "SELECT count(*) FROM tenants")
adv_before=$(psql_ "SELECT count(*) FROM advisory.advisories")
migrations_before=$(psql_ "SELECT count(*) FROM schema_migrations")
echo "before: tenants=$tenants_before advisories=$adv_before migrations=$migrations_before"

out=$(cd "$work/prod" && ./scripts/backup-now.sh test)
file=$(basename "$(tail -n 1 <<<"$out")")
[[ "$file" == cvecatcher-*-test.tar.age ]] || fail "backup file name: $file"
bk "rclone lsf remote:vc-backups/cvecatcher" | grep -qx "$file" || fail "backup not on S3"
dc exec -T backup sh -c "head -c 64 /backups/$file" | grep -q 'age-encryption.org/v1' || fail "backup is not age-encrypted"
pass "backup $file encrypted and uploaded to S3"
sleep 35
grep -q '"backup":{"ok":true' <<<"$(status_json)" || fail "status page does not see the backup"
pass "status page sees the fresh backup"

# Disaster: lose the server (every volume except the S3 bucket), recreate, restore from S3.
dc down >/dev/null 2>&1
for v in pg-data pg-wal-archive backups backup-state worker-work worker-tmp caddy-data caddy-config; do docker volume rm "${COMPOSE_PROJECT_NAME}_$v" >/dev/null; done
pass "server lost (all volumes but S3 deleted)"
dc up -d --wait s3 >/dev/null 2>&1 # the S3 stand-in; real storage is outside the server
start=$(date +%s)
(cd "$work/prod" && ./scripts/restore.sh "$work/identity.txt" latest) || { dc logs --tail 80; fail "restore.sh"; }
pass "restore from S3 + stack healthy in $(( $(date +%s) - start )) s"
tenants_after=$(psql_ "SELECT count(*) FROM tenants")
proof=$(psql_ "SELECT count(*) FROM tenants WHERE id = 't-restore-proof'")
migrations_after=$(psql_ "SELECT count(*) FROM schema_migrations")
echo "after: tenants=$tenants_after migrations=$migrations_after"
[[ "$proof" == 1 && "$tenants_after" == "$tenants_before" ]] || fail "tenant rows not restored"
[[ "$migrations_after" == "$migrations_before" ]] || fail "schema_migrations differ"
pass "data restored (tenants $tenants_after, migrations $migrations_after)"
[[ "$(psql_ "SELECT count(*) FROM advisory.advisories WHERE id = 'TEST-RESTORE-PROOF'")" == 0 ]] || fail "advisory rows were backed up"
pass "advisory data left out of the backup (schema restored, rows re-downloaded by the worker)"
[[ "$(dc exec -T postgres sh -c 'ls /wal-archive | grep -c "^0"')" -ge 1 ]] || fail "no WAL segment archived after the restore"
pass "WAL archiving works on the restored server"
