#!/bin/sh
# Installs ar-gate from group AR into active-response/bin as ar-gate and ar-gate-repeat, reloads agent once on change.
# ar-gate-repeat is a separate executable so execd keys ar_repeat (86400 s) apart from ar_block (600 s).
SRC=/var/ossec/etc/shared/ar-gate.sh
BIN=/var/ossec/active-response/bin
[ -f "$SRC" ] || { echo "ar-bootstrap: marker missing"; exit 0; }
CHANGED=0
for NAME in ar-gate ar-gate-repeat; do
  DST="$BIN/$NAME"
  if [ -f "$DST" ] && cmp -s "$SRC" "$DST"; then
    continue
  fi
  install -o root -g wazuh -m 0750 "$SRC" "$DST" || { echo "ar-bootstrap: install $NAME failed"; exit 1; }
  CHANGED=1
done
SUM=$(sha256sum "$BIN/ar-gate" | cut -c1-16)
if [ "$CHANGED" -eq 0 ]; then
  echo "ar-bootstrap: ok $SUM"
  exit 0
fi
echo "ar-bootstrap: installed ar-gate ar-gate-repeat $SUM, reloading agent"
# execd reads ar.conf before modulesd starts, so one extra reload is needed for execd to see new binaries.
setsid /var/ossec/active-response/bin/restart.sh agent reload >/dev/null 2>&1 < /dev/null &
exit 0
