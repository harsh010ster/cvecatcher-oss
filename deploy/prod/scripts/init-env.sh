#!/bin/bash
# Creates deploy/prod/.env from .env.example with fresh random secrets, and tenant-routing.json. Never overwrites a
# value: on an existing .env (an upgrade; scripts/upgrade.sh runs this) it only adds generated secrets that are
# missing or empty.
#   ./scripts/init-env.sh
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
rnd() { openssl rand -base64 "$1" | tr -d '\n'; }
hex() { openssl rand -hex "$1"; }
[[ -z "${1:-}" ]] || { echo "usage: $0" >&2; exit 2; }
# Generated secrets: name and generator. Passwords are hex because they go into DATABASE_URLs.
generated() {
  printf '%s %s\n' POSTGRES_PASSWORD "$(hex 24)" TEMPORAL_DB_PASSWORD "$(hex 24)" \
    VC_DB_API_PASSWORD "$(hex 24)" VC_DB_WORKER_PASSWORD "$(hex 24)" VC_DB_BRIDGE_PASSWORD "$(hex 24)" \
    VC_KMS_LOCAL_MASTER_KEY "$(rnd 32)" VC_EMAIL_UNSUBSCRIBE_SECRETS "$(hex 32)"
}
if [[ -e .env ]]; then
  added=()
  while read -r name value; do
    if ! grep -q "^${name}=." .env; then
      if grep -q "^${name}=" .env; then sed -i "s|^${name}=$|${name}=${value}|" .env; else printf '%s=%s\n' "$name" "$value" >> .env; fi
      added+=("$name")
    fi
  done < <(generated)
  if (( ${#added[@]} )); then echo "Added to .env: ${added[*]}"; else echo ".env exists; nothing to add." >&2; fi
else
  cp .env.example .env
  chmod 600 .env
  while read -r name value; do sed -i "s|^${name}=$|${name}=${value}|" .env; done < <(generated)
  echo "Wrote .env with generated secrets. Now fill in VC_DOMAIN, ACME_EMAIL, VC_TENANT_ID, sign-in and backup settings."
  echo "Copy VC_KMS_LOCAL_MASTER_KEY to your password manager now: backups cannot be used without it."
fi
if [[ ! -e tenant-routing.json ]]; then
  tenant=$(sed -n 's/^VC_TENANT_ID=//p' .env); region=$(sed -n 's/^VC_REGION=//p' .env)
  printf '{\n  "tenants": {\n    "%s": { "region": "%s", "githubInstallations": [], "slackTeams": [] }\n  }\n}\n' "${tenant:-CHANGE-ME}" "${region:-eu}" > tenant-routing.json
  chmod 644 tenant-routing.json
  echo "Wrote tenant-routing.json (webhook routing ids, no secrets); add your GitHub App installation id."
fi
grep -q '^BACKUP_AGE_RECIPIENT=.\+' .env || cat <<'MSG'
Backups need an age key pair. Make it on YOUR computer, not on the server:
  age-keygen -o cvecatcher-backup.age-identity.txt   # prints "Public key: age1..."
Put the public key in .env as BACKUP_AGE_RECIPIENT. Store the identity file in your password manager (and print it).
MSG
