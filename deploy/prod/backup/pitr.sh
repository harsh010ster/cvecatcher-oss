#!/bin/bash
# Point-in-time copy of the database, for undoing a mistake (RUNBOOK.md "Undo a mistake"). Never touches the live
# server: replays the newest base backup older than the target plus the archived WAL into a scratch data directory
# and serves it on port 5433 inside this container, read-only once the target is reached, until stopped.
#   pitr.sh "2026-11-29 14:05:00+00"
source /usr/local/bin/vc/lib.sh
target="${1:?usage: pitr.sh \"YYYY-MM-DD HH:MM:SS+00\"}"
target_epoch=$(date -u -d "$target" +%s) || die "cannot read the time $target"
base=""
for d in $(ls -1d /wal-archive/base/2* 2>/dev/null | sort); do
  ts=$(basename "$d"); be=$(date -u -d "${ts:0:4}-${ts:4:2}-${ts:6:2} ${ts:9:2}:${ts:11:2}:${ts:13:2}" +%s)
  (( be <= target_epoch )) && base="$d"
done
[[ -n "$base" ]] || die "no base backup older than $target (they are taken weekly: backup/basebackup.sh)"
data=/backups/.pitr
rm -rf "$data"; mkdir -m 700 "$data"
tar -xzf "$base/base.tar.gz" -C "$data"
cat >> "$data/postgresql.auto.conf" <<CONF
restore_command = 'gunzip -c /wal-archive/%f.gz > %p'
recovery_target_time = '$target'
recovery_target_action = 'pause'
archive_mode = off
port = 5433
# Must be >= the live server's (docker-compose.yml passes max_connections=150 on its command line).
max_connections = 200
listen_addresses = 'localhost'
CONF
touch "$data/recovery.signal"
log "replaying to the target" "\"base\":\"$(basename "$base")\""
echo "When the log says 'pausing at the end of recovery', copy what you need from another shell, e.g.:"
echo "  docker exec vc-pitr pg_dump -h localhost -p 5433 -U cvecatcher -d cvecatcher -t <table> --data-only > rows.sql"
echo "Stop with Ctrl-C (or: docker stop vc-pitr); the copy is deleted."
trap 'rm -rf "$data"' EXIT
postgres -D "$data" -c hba_file="$data/pg_hba.conf"
