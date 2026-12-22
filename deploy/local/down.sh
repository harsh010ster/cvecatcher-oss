#!/usr/bin/env bash
# Stops cvecatcher on this computer. Your data (accounts, repos, reports, e-mails in Mailpit) is kept for the next
# deploy/local/up.sh. To delete it: deploy/local/reset.sh.
source "$(dirname "$0")/lib.sh"
require_docker
export_runtime_env
# Every profile, so the optional smee forwarder stops too.
docker compose --profile webhooks down --remove-orphans
say "Stopped. Your data is kept; deploy/local/up.sh starts again."
