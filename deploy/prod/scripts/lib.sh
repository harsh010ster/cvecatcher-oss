#!/bin/bash
# Shared by the host scripts. Sourced.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ -f .env ]] || { echo "deploy/prod/.env missing: run scripts/init-env.sh first" >&2; exit 1; }
APPS="caddy status web api webhook-bridge worker"
dc() { docker compose "$@"; }
env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }
env_set() { # env_set KEY VALUE (replaces the line, keeps the file mode)
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}
say() { printf '\n==> %s\n' "$*"; }
