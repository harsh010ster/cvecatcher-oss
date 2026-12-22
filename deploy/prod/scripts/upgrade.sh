#!/bin/bash
# Upgrade to the checked-out revision: build images tagged with the git revision while the old ones keep running,
# take a "pre-upgrade" backup, switch, wait until every service is healthy. On failure: scripts/rollback.sh.
#   git pull && deploy/prod/scripts/upgrade.sh
source "$(dirname "$0")/lib.sh"
prev=$(env_get VC_IMAGE_TAG); prev=${prev:-local}
new=$(git rev-parse --short=12 HEAD)
[[ -z "$(git status --porcelain -- ../.. 2>/dev/null)" ]] || echo "warning: the checkout has local changes; they are built in" >&2
if [[ "$new" == "$prev" ]]; then echo "already running $new"; fi

say "adding secrets this version needs to .env (never changes existing values)"
./scripts/init-env.sh

# Disk: every upgrade builds a full set of images. Keep only the running version and this one (scripts/rollback.sh
# needs the one before); drop other cvecatcher-* images, dangling layers and old build cache. Runs before the build
# too: an upgrade that failed never reached the cleanup at the end, so its images stayed. Never fails the upgrade.
free_disk() {
  docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '^cvecatcher-' | while read -r ref; do
    t=${ref##*:}
    [[ "$t" == "$new" || "$t" == "$prev" ]] || docker image rm "$ref" >/dev/null 2>&1 || true
  done
  docker image prune -f >/dev/null 2>&1 || true
  docker builder prune -f --filter "until=$1" >/dev/null 2>&1 || true
  df -h / 2>/dev/null | tail -1 || true
}
say "freeing disk before the build (keeps $prev)"
free_disk 24h

say "building images $new (the running stack is not touched)"
# No --pull: base images are pinned to exact versions; re-checking them on every upgrade only spends Docker Hub
# pull quota (shared per server IP) and time. Bump a pinned image in the repository to change it.
VC_IMAGE_TAG=$new dc build

say "pre-upgrade backup"
if dc ps --status running --services | grep -qx backup; then dc exec -T backup backup.sh pre-upgrade
else echo "backup service not running (first install?): skipped"; fi

say "switching $prev -> $new"
echo "$(date -u +%FT%TZ) $prev -> $new" >> .deploy-history
env_set VC_IMAGE_TAG "$new"
if ! dc up -d --remove-orphans --wait --wait-timeout 600; then
  dc ps
  echo "Upgrade did not become healthy. Logs: docker compose logs --tail 200 <service>. Roll back: scripts/rollback.sh" >&2
  exit 1
fi
# Caddy reads its config only at start. The Caddyfile is bind-mounted as a single file: git replaces a changed file (new
# inode) and the container keeps seeing the old one, so a reload is not enough. Recreate the container when it changed.
caddy_sum=$(sha256sum Caddyfile | cut -c1-16)
if [[ "$caddy_sum" != "$(cat .caddy-config-sum 2>/dev/null || true)" ]]; then
  if dc up -d --no-deps --force-recreate --wait caddy; then echo "$caddy_sum" > .caddy-config-sum
  else echo "warning: caddy did not come back; see: docker compose logs caddy" >&2; fi
fi
say "upgraded to $new"
dc ps
say "removing images older than $prev (keeps $new and $prev)"
free_disk 72h
