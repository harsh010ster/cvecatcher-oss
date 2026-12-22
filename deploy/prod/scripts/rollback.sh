#!/bin/bash
# Switch back to the image tag that ran before the last upgrade (images are kept locally, nothing is rebuilt).
# Database migrations are forward-only: if the new version migrated the schema and the old one fails on it, restore
# the "pre-upgrade" backup as well (RUNBOOK.md "Rollback").
#   deploy/prod/scripts/rollback.sh
source "$(dirname "$0")/lib.sh"
[[ -s .deploy-history ]] || { echo "no upgrade recorded in .deploy-history" >&2; exit 1; }
line=$(tail -n 1 .deploy-history)
prev=$(awk '{print $2}' <<<"$line"); cur=$(env_get VC_IMAGE_TAG)
for img in worker api web webhook-bridge backup; do
  docker image inspect "cvecatcher-$img:$prev" >/dev/null 2>&1 || { echo "image cvecatcher-$img:$prev is gone; build it: git checkout <rev> && VC_IMAGE_TAG=$prev docker compose build" >&2; exit 1; }
done
say "rolling back $cur -> $prev"
env_set VC_IMAGE_TAG "$prev"
echo "$(date -u +%FT%TZ) $cur -> $prev (rollback)" >> .deploy-history
dc up -d --wait --wait-timeout 600
say "running $prev"
