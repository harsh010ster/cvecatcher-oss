#!/usr/bin/env bash
# Deletes ALL local data: accounts, workspaces, repos, reports, e-mails in Mailpit, cached advisory data, the local
# certificates. Keeps deploy/local/.env (your pasted app ids and the generated secrets) and the built images.
#   deploy/local/reset.sh        asks first
#   deploy/local/reset.sh -y     no question (scripts)
source "$(dirname "$0")/lib.sh"
require_docker
if [ "${1:-}" != "-y" ]; then
  printf 'Delete all local cvecatcher data (accounts, repos, reports, e-mails)? Type yes: '
  read -r answer
  [ "$answer" = "yes" ] || { say "Nothing deleted."; exit 0; }
fi
export_runtime_env
docker compose --profile webhooks down --volumes --remove-orphans
say "All local data deleted. deploy/local/up.sh starts fresh (the first start downloads advisory data again)."
