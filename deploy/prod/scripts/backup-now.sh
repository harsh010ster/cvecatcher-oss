#!/bin/bash
# Take a backup now (same as the nightly one, labelled "manual" unless you give a label).
#   deploy/prod/scripts/backup-now.sh [label]
source "$(dirname "$0")/lib.sh"
dc exec -T backup backup.sh "${1:-manual}"
