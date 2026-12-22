#!/bin/bash
# Shared settings of the backup scripts. Sourced, not run.
set -euo pipefail

: "${PGHOST:=postgres}" "${PGUSER:=cvecatcher}"
export PGHOST PGUSER PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}"
# Databases in a backup.
BACKUP_DATABASES="${BACKUP_DATABASES:-cvecatcher temporal temporal_visibility}"
# Advisory data (feeds, match cache) and the registry HTTP cache are re-downloadable: schema kept, rows not.
# Their feed cursors live in the same schema, so a restored server re-syncs from scratch.
BACKUP_EXCLUDE_DATA="${BACKUP_EXCLUDE_DATA:-advisory.* registry.*}"
BACKUP_PREFIX="${BACKUP_PREFIX:-cvecatcher}"
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
BACKUP_LOCAL_KEEP="${BACKUP_LOCAL_KEEP:-3}"
STATE_FILE="${STATE_FILE:-/state/backup.json}"

# rclone remote "remote" built from env (no config file): any S3-compatible provider.
export RCLONE_CONFIG_REMOTE_TYPE=s3
export RCLONE_CONFIG_REMOTE_PROVIDER="${BACKUP_S3_PROVIDER:-Other}"
export RCLONE_CONFIG_REMOTE_ENDPOINT="${BACKUP_S3_ENDPOINT:-}"
export RCLONE_CONFIG_REMOTE_REGION="${BACKUP_S3_REGION:-}"
export RCLONE_CONFIG_REMOTE_ACCESS_KEY_ID="${BACKUP_S3_ACCESS_KEY_ID:-}"
export RCLONE_CONFIG_REMOTE_SECRET_ACCESS_KEY="${BACKUP_S3_SECRET_ACCESS_KEY:-}"
export RCLONE_CONFIG_REMOTE_FORCE_PATH_STYLE="${BACKUP_S3_FORCE_PATH_STYLE:-true}"
# Buckets with object lock / no ListBuckets permission: never try to create the bucket.
export RCLONE_CONFIG_REMOTE_NO_CHECK_BUCKET=true
export RCLONE_S3_NO_CHECK_BUCKET=true
REMOTE_DIR="remote:${BACKUP_S3_BUCKET:-}/${BACKUP_PREFIX}"

log() { printf '{"time":"%s","service":"backup","msg":"%s"%s}\n' "$(date -u +%FT%TZ)" "$1" "${2:+,$2}"; }
die() { log "$1" '"level":"error"'; exit 1; }

remote_configured() { [[ -n "${BACKUP_S3_BUCKET:-}" && -n "${BACKUP_S3_ACCESS_KEY_ID:-}" ]]; }

ping() { # ping <suffix>: healthchecks.io-style dead man's switch (suffix "" = success, "/fail", "/start")
  [[ -n "${BACKUP_HEARTBEAT_URL:-}" ]] || return 0
  curl -fsS -m 10 --retry 3 -o /dev/null "${BACKUP_HEARTBEAT_URL}$1" || log "heartbeat ping failed"
}
