#!/bin/bash
# One backup now: pg_dump of each database (custom format) + roles, tarred with a manifest, encrypted with age to
# BACKUP_AGE_RECIPIENT, kept in /backups (last BACKUP_LOCAL_KEEP) and uploaded to S3; S3 copies older than
# BACKUP_RETENTION_DAYS are deleted. Writes /state/backup.json (read by the status page) and pings the heartbeat.
#   backup.sh [label]     label (default "nightly") goes into the file name, e.g. "pre-upgrade"
source /usr/local/bin/vc/lib.sh
label="${1:-nightly}"
[[ "$label" =~ ^[a-z0-9-]+$ ]] || die "label must be [a-z0-9-]+"
[[ -n "${BACKUP_AGE_RECIPIENT:-}" ]] || die "BACKUP_AGE_RECIPIENT is required (age public key)"

ts=$(date -u +%Y%m%dT%H%M%SZ)
name="${BACKUP_PREFIX}-${ts}-${label}.tar.age"
work=$(mktemp -d /backups/.work.XXXXXX)
attempt=$(date -u +%FT%TZ)
write_state() { # write_state <ok> ; keeps the previous lastSuccess on failure
  local prev=""
  [[ -f "$STATE_FILE" ]] && prev=$(sed -n 's/.*"lastSuccess":"\([^"]*\)".*/\1/p' "$STATE_FILE")
  local success="$prev"; [[ "$1" == true ]] && success="$attempt"
  printf '{"ok":%s,"lastAttempt":"%s","lastSuccess":"%s","file":"%s","offsite":%s}\n' "$1" "$attempt" "$success" "$name" "$(remote_configured && echo true || echo false)" > "$STATE_FILE.tmp"
  mv "$STATE_FILE.tmp" "$STATE_FILE"
}
fail() { rm -rf "$work" "/backups/$name.part"; write_state false; ping /fail; die "$1"; }
trap 'fail "backup failed (line $LINENO)"' ERR
ping /start

excludes=()
for p in $BACKUP_EXCLUDE_DATA; do excludes+=("--exclude-table-data=$p"); done
pg_dumpall --globals-only --no-role-passwords > "$work/globals.sql"
for db in $BACKUP_DATABASES; do
  if [[ "$db" == cvecatcher ]]; then pg_dump -Fc -Z 6 "${excludes[@]}" -d "$db" -f "$work/$db.dump"
  else pg_dump -Fc -Z 6 -d "$db" -f "$work/$db.dump"; fi
done
server_version=$(psql -d postgres -Atc 'SHOW server_version')
{
  printf '{"format":1,"created":"%s","label":"%s","serverVersion":"%s","imageTag":"%s","databases":"%s","excludedData":"%s","files":{' \
    "$attempt" "$label" "$server_version" "${VC_IMAGE_TAG:-unknown}" "$BACKUP_DATABASES" "$BACKUP_EXCLUDE_DATA"
  sep=""
  for f in "$work"/*.sql "$work"/*.dump; do
    printf '%s"%s":{"sha256":"%s","bytes":%s}' "$sep" "$(basename "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")"; sep=","
  done
  printf '}}\n'
} > "$work/manifest.json"

tar -C "$work" -cf - . | age -r "$BACKUP_AGE_RECIPIENT" > "/backups/$name.part"
mv "/backups/$name.part" "/backups/$name"
rm -rf "$work"
size=$(stat -c %s "/backups/$name")
log "backup written" "\"file\":\"$name\",\"bytes\":$size"

# Keep the newest BACKUP_LOCAL_KEEP local copies (pre-upgrade backups count too).
ls -1t /backups/"${BACKUP_PREFIX}"-*.tar.age 2>/dev/null | tail -n +$((BACKUP_LOCAL_KEEP + 1)) | xargs -r rm -f

if remote_configured; then
  rclone copyto --s3-no-check-bucket --retries 5 "/backups/$name" "$REMOTE_DIR/$name"
  rclone check --one-way --size-only --include "$name" /backups "$REMOTE_DIR" >/dev/null 2>&1 || fail "uploaded copy does not match"
  rclone delete --min-age "${BACKUP_RETENTION_DAYS}d" --include "${BACKUP_PREFIX}-*.tar.age" "$REMOTE_DIR"
  log "backup uploaded" "\"file\":\"$name\",\"retentionDays\":$BACKUP_RETENTION_DAYS"
fi
trap - ERR
write_state true
ping ""
echo "/backups/$name"
