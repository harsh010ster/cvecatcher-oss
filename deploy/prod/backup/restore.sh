#!/bin/bash
# Restores a backup made by backup.sh into the running Postgres, replacing the databases it contains.
#   restore.sh latest              newest backup on S3 (falls back to the newest local one if S3 is not configured)
#   restore.sh latest-local        newest file in /backups
#   restore.sh <name>              a file name in /backups or on S3, e.g. cvecatcher-20261129T031500Z-nightly.tar.age
#   restore.sh --list              list backups (local and S3)
# Needs the age private key: AGE_IDENTITY_FILE=<path>, or "-" to read it from stdin (deploy/prod/scripts/restore.sh
# does that). Stop every app before restoring (the host script does): open connections to the restored databases
# are terminated.
source /usr/local/bin/vc/lib.sh
AGE_IDENTITY_FILE="${AGE_IDENTITY_FILE:-/run/age/identity.txt}"
what="${1:-}"
[[ -n "$what" ]] || die "usage: restore.sh latest | latest-local | <file name> | --list"

if [[ "$what" == --list ]]; then
  echo "local (/backups):"; ls -1 /backups/"${BACKUP_PREFIX}"-*.tar.age 2>/dev/null | xargs -r -n1 basename || true
  if remote_configured; then echo "S3 ($BACKUP_S3_BUCKET/$BACKUP_PREFIX):"; rclone lsf --include "${BACKUP_PREFIX}-*.tar.age" "$REMOTE_DIR" | sort; fi
  exit 0
fi
work=$(mktemp -d /backups/.restore.XXXXXX)
trap 'rm -rf "$work"' EXIT
if [[ "$AGE_IDENTITY_FILE" == - ]]; then
  # Identity on stdin (scripts/restore.sh pipes it in, so it never lands in a volume or a world-readable file).
  (umask 077; cat > "$work/identity.txt"); AGE_IDENTITY_FILE="$work/identity.txt"
fi
[[ -r "$AGE_IDENTITY_FILE" ]] || die "age identity not readable at $AGE_IDENTITY_FILE"
latest_local() { ls -1 /backups/"${BACKUP_PREFIX}"-*.tar.age 2>/dev/null | sort | tail -n 1; }
case "$what" in
  latest-local) src=$(latest_local); [[ -n "$src" ]] || die "no local backup" ;;
  latest)
    if remote_configured; then
      name=$(rclone lsf --include "${BACKUP_PREFIX}-*.tar.age" "$REMOTE_DIR" | sort | tail -n 1)
      [[ -n "$name" ]] || die "no backup on S3"
      rclone copyto "$REMOTE_DIR/$name" "$work/$name"; src="$work/$name"
    else src=$(latest_local); [[ -n "$src" ]] || die "no local backup and S3 not configured"; fi ;;
  */*|*..*) die "give a file name, not a path" ;;
  *)
    if [[ -f "/backups/$what" ]]; then src="/backups/$what"
    elif remote_configured; then rclone copyto "$REMOTE_DIR/$what" "$work/$what"; src="$work/$what"
    else die "$what not found"; fi ;;
esac
log "restoring" "\"file\":\"$(basename "$src")\""

mkdir "$work/x"
age -d -i "$AGE_IDENTITY_FILE" "$src" | tar -C "$work/x" -xf -
[[ -f "$work/x/manifest.json" ]] || die "not a cvecatcher backup (no manifest.json)"
# Verify every file against the manifest before touching the database.
for f in "$work"/x/*.sql "$work"/x/*.dump; do
  b=$(basename "$f")
  want=$(grep -o "\"$b\":{\"sha256\":\"[0-9a-f]*\"" "$work/x/manifest.json" | sed 's/.*"sha256":"\([0-9a-f]*\)"/\1/')
  [[ -n "$want" && "$want" == "$(sha256sum "$f" | cut -d' ' -f1)" ]] || die "checksum mismatch for $b"
done
dbs=$(sed -n 's/.*"databases":"\([^"]*\)".*/\1/p' "$work/x/manifest.json")

# Roles: the fresh stack's init script created ours with the passwords from .env; this adds any role a migration
# created (e.g. vc_git_router). "already exists" errors are expected and ignored.
psql -d postgres -q -v ON_ERROR_STOP=0 -f "$work/x/globals.sql" >/dev/null 2>&1 || true

for db in $dbs; do
  [[ -f "$work/x/$db.dump" ]] || die "manifest lists $db but the dump is missing"
  owner=$(psql -d postgres -Atc "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$db'")
  [[ -n "$owner" ]] || owner=$([[ "$db" == temporal* ]] && echo temporal || echo "$PGUSER")
  psql -d postgres -v ON_ERROR_STOP=1 -q <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$db' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "$db" WITH (FORCE);
CREATE DATABASE "$db" OWNER "$owner";
REVOKE CONNECT ON DATABASE "$db" FROM PUBLIC;
SQL
  [[ "$db" == temporal* ]] && psql -d postgres -qc "GRANT CONNECT ON DATABASE \"$db\" TO temporal"
  pg_restore -d "$db" --exit-on-error -j 2 "$work/x/$db.dump"
  log "database restored" "\"database\":\"$db\""
done
log "restore finished" "\"file\":\"$(basename "$src")\""
