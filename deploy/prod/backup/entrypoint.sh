#!/bin/bash
# schedule (default): run backup.sh every day at BACKUP_TIME (UTC, HH:MM) and basebackup.sh every BASEBACKUP_WEEKDAY.
# Anything else is run as a command: backup.sh, restore.sh ..., basebackup.sh, bash.
source /usr/local/bin/vc/lib.sh
if [[ "${1:-schedule}" != schedule ]]; then exec "$@"; fi

BACKUP_TIME="${BACKUP_TIME:-03:15}"
BASEBACKUP_WEEKDAY="${BASEBACKUP_WEEKDAY:-7}" # ISO weekday, 7 = Sunday
[[ "$BACKUP_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "BACKUP_TIME must be HH:MM (UTC)"
[[ -n "${BACKUP_AGE_RECIPIENT:-}" ]] || die "BACKUP_AGE_RECIPIENT is required (age public key)"
remote_configured || log "S3 storage not configured: backups are kept on this server only" '"level":"warn"'

trap 'exit 0' TERM INT
log "backup scheduler started" "\"at\":\"$BACKUP_TIME UTC\""
while true; do
  now=$(date -u +%s)
  next=$(date -u -d "today $BACKUP_TIME" +%s)
  (( next <= now )) && next=$(date -u -d "tomorrow $BACKUP_TIME" +%s)
  sleep $(( next - now )) & wait $!
  backup.sh || log "nightly backup failed" '"level":"error"'
  if [[ "$(date -u +%u)" == "$BASEBACKUP_WEEKDAY" ]]; then basebackup.sh || log "base backup failed" '"level":"error"'; fi
done
