#!/bin/bash
# Container health: Postgres reachable, and the last backup attempt did not fail (state written by backup.sh).
# Staleness (no backup for > 26 h) is reported by the status page and the heartbeat, not here.
source /usr/local/bin/vc/lib.sh
pg_isready -q -t 5 || exit 1
[[ ! -f "$STATE_FILE" ]] || grep -q '"ok":true' "$STATE_FILE"
