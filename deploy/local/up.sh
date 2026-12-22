#!/usr/bin/env bash
# Starts cvecatcher on this computer (docs/local-testing.md). Safe to run again: your data is kept.
#   deploy/local/up.sh              build what changed, start, wait until healthy, print the URLs
#   deploy/local/up.sh --no-build   start with the images you already have
# 1. checks Docker is running; 2. first run: writes deploy/local/.env with random secrets (never overwrites a value,
# only adds missing secrets); 3. builds the images; 4. starts everything; 5. waits for every health check; 6. prints
# the URLs to open.
source "$(dirname "$0")/lib.sh"

build=1
for a in "$@"; do
  case "$a" in
    --no-build) build=0 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) die "unknown option $a (try --help)" ;;
  esac
done

require_docker

# Docker Desktop's memory limit: the stack idles at about 1.5 GB and a scan adds about 1 GB (docs/local-testing.md).
mem=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
if [ "${mem:-0}" -gt 0 ] && [ "$mem" -lt 4000000000 ]; then
  say "WARNING: Docker has only $((mem / 1000000)) MB of memory. Give it at least 4 GB (Docker Desktop > Settings > Resources)."
fi

# ---- .env: generated secrets (hex for passwords: they go into database URLs)
rnd_hex() { openssl rand -hex "$1"; }
rnd_b64() { openssl rand -base64 "$1" | tr -d '\n'; }
command -v openssl >/dev/null 2>&1 || die "openssl is missing (it comes with macOS and most Linux systems)."
generated_names="POSTGRES_PASSWORD TEMPORAL_DB_PASSWORD VC_DB_API_PASSWORD VC_DB_WORKER_PASSWORD VC_DB_BRIDGE_PASSWORD VC_KMS_LOCAL_MASTER_KEY VC_EMAIL_UNSUBSCRIBE_SECRETS"
generate() {
  case "$1" in
    VC_KMS_LOCAL_MASTER_KEY) rnd_b64 32 ;;
    VC_EMAIL_UNSUBSCRIBE_SECRETS) rnd_hex 32 ;;
    *) rnd_hex 24 ;;
  esac
}

if [ ! -f .env ]; then
  umask 077
  {
    cat <<'HEAD'
# cvecatcher on your computer: settings and secrets (made by up.sh; docs/local-testing.md explains every line).
# This file stays on your computer (it is git-ignored). Edit it, then run deploy/local/up.sh again.

# You can use everything without filling in anything here: sign in with an e-mail link (it arrives in Mailpit) and
# connect a Git host with an access token.

# ---------------------------------------------------------------- way 2: sign in with your own GitHub (optional)
# GitHub OAuth app (sign-in). Callback URL: http://localhost:3000/v1/auth/github/callback
VC_AUTH_GITHUB_CLIENT_ID=
VC_AUTH_GITHUB_CLIENT_SECRET=
# Google OAuth client (sign-in, optional). Redirect URI: http://localhost:3000/v1/auth/google/callback
VC_AUTH_GOOGLE_CLIENT_ID=
VC_AUTH_GOOGLE_CLIENT_SECRET=
# GitHub App (connect repositories). Callback URL: http://localhost:3000/connect/callback
# Put the private key file you download from GitHub next to this file as github-app.pem (no need to paste it here).
GITHUB_APP_ID=
VC_GITHUB_APP_SLUG=
VC_GITHUB_APP_CLIENT_ID=
VC_GITHUB_APP_CLIENT_SECRET=
GITHUB_APP_PRIVATE_KEY=
# The GitHub App's webhook secret (any long random text; the same value in the App's settings).
GITHUB_WEBHOOK_SECRET=

# ---------------------------------------------------------------- way 3: push webhooks via smee.io (optional)
# A channel from https://smee.io (click "Start a new channel", copy its URL). Empty = no webhooks; use "Rescan now".
SMEE_URL=

# ---------------------------------------------------------------- optional
# A GitHub token (no scopes needed) raises GitHub's rate limit for scans of public repos.
GITHUB_TOKEN=
NVD_API_KEY=
LOG_LEVEL=info

# ---------------------------------------------------------------- generated secrets (local only; reset.sh keeps them)
HEAD
    for n in $generated_names; do printf '%s=%s\n' "$n" "$(generate "$n")"; done
  } > .env
  chmod 600 .env
  say "Wrote deploy/local/.env with fresh random secrets."
else
  added=""
  for n in $generated_names; do
    if [ -z "$(env_value "$n")" ]; then
      grep -v "^$n=" .env > .env.tmp || true
      printf '%s=%s\n' "$n" "$(generate "$n")" >> .env.tmp
      cat .env.tmp > .env && rm -f .env.tmp
      added="$added $n"
    fi
  done
  [ -z "$added" ] || say "Added missing secrets to .env:$added"
fi

# Webhook routing ids (no secrets), read by the webhook bridge.
if [ ! -f tenant-routing.json ]; then
  printf '{\n  "tenants": {\n    "t-local": { "region": "eu", "githubInstallations": [], "slackTeams": [] }\n  }\n}\n' > tenant-routing.json
  chmod 644 tenant-routing.json
fi

export_runtime_env
if [ -n "$(env_value GITHUB_APP_ID)" ] && [ -z "$(env_value GITHUB_APP_PRIVATE_KEY)" ] && [ ! -f github-app.pem ]; then
  say "WARNING: GITHUB_APP_ID is set but deploy/local/github-app.pem is missing: connecting repositories will not work."
fi

# ---- build, start, wait
if [ "$build" = 1 ]; then
  say "Building the images (the first time takes 10 to 20 minutes; later runs reuse what did not change)..."
  dc build
fi
say "Starting (waits until every service is healthy; the first start downloads advisory data and takes a few minutes)..."
start=$(date +%s)
# The edge proxy reads deploy/local/Caddyfile only at start; restart it so a pulled change always applies.
dc restart edge >/dev/null 2>&1 || true
if ! dc up -d --no-build --remove-orphans --wait --wait-timeout 900; then
  say ""
  dc ps -a
  say ""
  say "Something did not start. The last lines of each service's log follow; 'docker compose logs <service>' in"
  say "deploy/local shows more. If a port is already in use, stop whatever uses 3000, 3001, 3004, 3005, 8025 or 8088."
  dc logs --tail 30
  exit 1
fi
say "Everything is up after $(( $(date +%s) - start )) s."

signin="any e-mail address; the sign-in link arrives in Mailpit"
if [ -n "$(env_value VC_AUTH_GITHUB_CLIENT_ID)" ] || [ -n "$(env_value VC_AUTH_GOOGLE_CLIENT_ID)" ]; then signin="e-mail link (Mailpit), or the sign-in apps you configured"; fi
admin="add VC_PLATFORM_ADMIN_EMAILS=<your sign-in e-mail> to deploy/local/.env and run up.sh again (deploy/local/README.md)"
if [ -n "$(env_value VC_PLATFORM_ADMIN_EMAILS)" ]; then admin="$APP_URL/admin/insights and /admin/flags after you sign in with that address"; fi
cat <<URLS

  Web app (sign in, connect a Git host, reports) $APP_URL
  Demo: signed-in product with sample data    http://localhost:3005
  E-mails the product sends (Mailpit)          $MAILPIT_URL
  Background jobs (Temporal UI)                $TEMPORAL_UI_URL
  API                                          $API_URL/healthz

  Sign-in: $signin
  Operator pages: $admin
  Check everything works:   deploy/local/smoke.sh
  Stop (keeps data):        deploy/local/down.sh
  Delete all local data:    deploy/local/reset.sh
URLS
