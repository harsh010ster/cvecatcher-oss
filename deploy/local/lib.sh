# Shared by up.sh, down.sh, reset.sh and smoke.sh. Written for the bash 3.2 that macOS ships (no associative arrays,
# no `sed -i`, no `timeout`), and for Linux.
set -euo pipefail
LOCAL_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$LOCAL_DIR/../.." && pwd)
cd "$LOCAL_DIR"

# Every URL the stack serves (all on 127.0.0.1).
APP_URL=http://localhost:3000
API_URL=http://localhost:3001
HOOKS_URL=http://localhost:3004
MAILPIT_URL=http://localhost:8025
TEMPORAL_UI_URL=http://localhost:8088

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Value of NAME in .env ("" when missing or empty). Quotes around the value are removed.
env_value() {
  [ -f .env ] || { printf ''; return 0; }
  sed -n "s/^$1=//p" .env | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Desktop (https://www.docker.com/products/docker-desktop/), start it, then run this again."
  docker info >/dev/null 2>&1 || die "Docker is not running. Start Docker Desktop (whale icon in the menu bar says 'running'), then run this again."
  docker compose version >/dev/null 2>&1 || die "'docker compose' is missing. Update Docker Desktop (or install the compose plugin on Linux)."
}

# Settings the compose file reads from the shell rather than .env.
export_runtime_env() {
  # GitHub App private key: the downloaded .pem file next to this script (a multi-line value is awkward in .env).
  if [ -z "$(env_value GITHUB_APP_PRIVATE_KEY)" ] && [ -f "$LOCAL_DIR/github-app.pem" ]; then
    GITHUB_APP_PRIVATE_KEY=$(cat "$LOCAL_DIR/github-app.pem")
    export GITHUB_APP_PRIVATE_KEY
  fi
}

# Compose profiles: "webhooks" (smee.io forwarder) when SMEE_URL is set.
profiles() {
  if [ -n "$(env_value SMEE_URL)" ]; then printf '%s' '--profile webhooks'; fi
}

dc() {
  # shellcheck disable=SC2046
  docker compose $(profiles) "$@"
}
