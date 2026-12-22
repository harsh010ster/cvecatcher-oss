#!/bin/bash
# Bring up a read-only copy of the database as it was at a moment in the past (same server, nothing live changes).
#   deploy/prod/scripts/pitr.sh "2026-11-29 14:05:00+00"
# Runs in a one-off backup container named vc-pitr; it stays in the foreground until Ctrl-C.
source "$(dirname "$0")/lib.sh"
dc run --rm --no-deps --name vc-pitr backup pitr.sh "${1:?usage: pitr.sh \"YYYY-MM-DD HH:MM:SS+00\"}"
