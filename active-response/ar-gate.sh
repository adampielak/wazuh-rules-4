#!/bin/sh
# ar-gate: AR wrapper. Forwards to stock firewall-drop only on agents in group AR.
# The presence of this file in etc/shared is the group membership marker.
# No cat/pipe helper: a lingering reader keeps execd's pipe open and blocks execd (and agentd keepalives).
cd /var/ossec || exit 1
MARKER=/var/ossec/etc/shared/ar-gate.sh
LOG=/var/ossec/logs/active-responses.log
FD=/var/ossec/active-response/bin/firewall-drop
[ -f "$MARKER" ] && exec "$FD"
# Not a member: skip add, but let delete through so leftover blocks still expire.
IFS= read -r INPUT || exit 0
case "$INPUT" in
  *'"command":"add"'*)
    printf '%s ar-gate: skipped add, agent not in group AR\n' "$(date '+%Y/%m/%d %H:%M:%S')" >> "$LOG"
    exit 0
    ;;
esac
printf '%s\n' "$INPUT" | exec "$FD"
