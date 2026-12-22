#!/bin/bash
# Weekly local base backup + WAL archive pruning, for point-in-time recovery on this server (RUNBOOK.md "Undo a
# mistake"). Postgres archives every WAL segment to the wal-archive volume (archive_command in docker-compose.yml);
# a base backup plus the WAL after it can replay to any moment. Keeps BASEBACKUP_KEEP base backups and the WAL
# needed by the oldest one. Not uploaded: offsite recovery uses the nightly dumps (backup.sh).
source /usr/local/bin/vc/lib.sh
BASEBACKUP_KEEP="${BASEBACKUP_KEEP:-2}"
ts=$(date -u +%Y%m%dT%H%M%SZ)
dir="/wal-archive/base/$ts"
mkdir -p /wal-archive/base
pg_basebackup -D "$dir.part" -Ft -z -X none --checkpoint=fast --label "vc-$ts"
mv "$dir.part" "$dir"
log "base backup written" "\"dir\":\"$dir\""
ls -1d /wal-archive/base/2* | sort | head -n -"$BASEBACKUP_KEEP" | xargs -r rm -rf
oldest=$(ls -1d /wal-archive/base/2* | sort | head -n 1)
# The first WAL segment the oldest kept base backup needs; everything older can go.
start_wal=$(tar -xzOf "$oldest/base.tar.gz" backup_label 2>/dev/null | sed -n 's/^START WAL LOCATION: .* (file \([0-9A-F]*\))$/\1/p')
if [[ -n "$start_wal" ]]; then
  pruned=0
  for f in /wal-archive/0*; do
    [[ -e "$f" ]] || continue
    seg=$(basename "$f"); seg="${seg%%.*}"
    if [[ "$seg" < "$start_wal" ]]; then rm -f "$f"; pruned=$((pruned + 1)); fi
  done
  log "wal archive pruned" "\"removed\":$pruned,\"keepFrom\":\"$start_wal\""
fi
