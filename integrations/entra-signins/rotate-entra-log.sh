#!/bin/bash
# Copies the sign-in log and empties the original, but only after a complete copy. Lines written
# between the copy and the truncation stay: they are appended to the copy.

set -euo pipefail

LOG_SRC="/var/ossec/logs/EntraID-signIns.log"
LOG_DST_DIR="/var/ossec/logs/EntraSignIn"

[ -s "$LOG_SRC" ] || exit 0
mkdir -p "$LOG_DST_DIR"
DST="$LOG_DST_DIR/EntraID-signIns_$(date "+%Y-%m-%d_%H-%M-%S").log"

if ! cp "$LOG_SRC" "$DST"; then
    rm -f "$DST"
    echo "Cannot copy $LOG_SRC to $LOG_DST_DIR, the log was left as it is" >&2
    exit 1
fi

COPIED=$(stat -c %s "$DST")
tail -c +$((COPIED + 1)) "$LOG_SRC" >> "$DST"
: > "$LOG_SRC"
