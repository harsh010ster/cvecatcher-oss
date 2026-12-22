#!/bin/bash
# Restore a backup into this server's Postgres: stops the apps, restores, starts everything, waits for health.
#   deploy/prod/scripts/restore.sh <age identity file> latest|latest-local|<backup file name>
#   deploy/prod/scripts/restore.sh --list
# The identity file is piped into the backup container; it is never copied into a volume.
source "$(dirname "$0")/lib.sh"
if [[ "${1:-}" == --list ]]; then dc run --rm --no-deps -T backup restore.sh --list; exit 0; fi
identity=${1:?usage: restore.sh <age identity file> latest|latest-local|<name>}; what=${2:?which backup}
[[ -r "$identity" ]] || { echo "cannot read $identity" >&2; exit 1; }

say "stopping the apps and Temporal (Postgres stays up)"
dc stop $APPS temporal
dc up -d --wait postgres
say "restoring $what"
dc run --rm --no-deps -T -e AGE_IDENTITY_FILE=- backup restore.sh "$what" < "$identity"
say "starting everything"
dc up -d --wait --wait-timeout 600
dc ps
echo "Restored. Advisory data is re-downloaded by the worker's feed sync (not in backups); findings stay as backed up."
