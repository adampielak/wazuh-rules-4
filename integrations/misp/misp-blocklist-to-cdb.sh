#!/bin/sh
# Builds the Wazuh CDB list etc/lists/misp-blocklist-ipv4 from the MISP IPv4 blocklist export.
# Format per Wazuh docs: one "key:" per line, used with lookup="address_match_key".
set -eu
URL="${MISP_BLOCKLIST_URL:-https://misp.example.com/blocklists/ipv4.txt}"
OUT="${CDB_OUT:-/var/ossec/etc/lists/misp-blocklist-ipv4}"
# The floor catches a broken export. The ceiling stops a wrong export (for example a whole feed
# leaking into the list) from loading a huge CDB into every analysisd.
MIN_ENTRIES="${MIN_ENTRIES:-50}"
MAX_ENTRIES="${MAX_ENTRIES:-20000}"
MIN_KEEP_PCT="${MIN_KEEP_PCT:-50}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsS ${CURL_OPTS:-} --max-time 120 -o "$TMP/raw" "$URL"
# Truncation guard: either a "# Entries: N" header in the export, or "$URL.sha256"
# (sha256sum format) published next to it.
declared="$(sed -n 's/^# Entries:[[:space:]]*//p' "$TMP/raw" | head -n1)"
if [ -z "$declared" ]; then
  want="$(curl -fsS ${CURL_OPTS:-} --max-time 30 "$URL.sha256" | awk 'NR==1{print $1}')" || want=""
  got="$(sha256sum "$TMP/raw" | awk '{print $1}')"
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "misp-cdb: no Entries header and sha256 mismatch (want=${want:-none} got=$got), abort" >&2; exit 1; }
fi

# Keep strict IPv4 only, drop private, loopback, CGNAT, link-local, multicast and reserved space.
grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$TMP/raw" | awk -F. '
  $1<=255 && $2<=255 && $3<=255 && $4<=255 &&
  $1!=0 && $1!=10 && $1!=127 && $1<224 &&
  !($1==172 && $2>=16 && $2<=31) && !($1==192 && $2==168) &&
  !($1==169 && $2==254) && !($1==100 && $2>=64 && $2<=127) {print}' > "$TMP/ips.pre"
PFX="${PROTECTED_PREFIXES_FILE:-/var/ossec/integrations/protected-prefixes.txt}"
MOD="${PROTECTED_PREFIXES_MOD:-/var/ossec/integrations/protected_prefixes.py}"
python3 -I "$MOD" --drop "$PFX" < "$TMP/ips.pre" > "$TMP/ips.f" || { echo "misp-cdb: prefix filter failed, abort" >&2; exit 1; }
LC_ALL=C sort -u "$TMP/ips.f" > "$TMP/ips"
count="$(wc -l < "$TMP/ips" | tr -d ' ')"

[ -z "$declared" ] || [ "$count" -le "$declared" ] || { echo "misp-cdb: header Entries=$declared vs parsed=$count, abort" >&2; exit 1; }
[ "$count" -ge "$MIN_ENTRIES" ] || { echo "misp-cdb: only $count entries (< $MIN_ENTRIES), abort" >&2; exit 1; }
[ "$count" -le "$MAX_ENTRIES" ] || { echo "misp-cdb: $count entries (> $MAX_ENTRIES), abort" >&2; exit 1; }
if [ -s "$OUT" ]; then
  old="$(wc -l < "$OUT" | tr -d ' ')"
  [ $((count * 100)) -ge $((old * MIN_KEEP_PCT)) ] || { echo "misp-cdb: shrink $old -> $count (< ${MIN_KEEP_PCT}%), abort" >&2; exit 1; }
fi

sed 's/$/:/' "$TMP/ips" > "$TMP/cdb"
if [ -f "$OUT" ] && cmp -s "$TMP/cdb" "$OUT"; then echo "misp-cdb: unchanged ($count)"; exit 0; fi
# Upload through the manager API (PUT /lists/files) instead of writing the file directly: the
# manager validates and writes the list, cluster integrity sync then distributes it to the workers.
# Expect: is cleared because api.yaml max_upload_size=0 rejects "Expect: 100-continue" uploads.
# API_UPLOAD=0 falls back to the direct file write.
api_token() {
  WAZUH_URL="${WAZUH_URL:-https://127.0.0.1:55000}"
  : "${WAZUH_USER:?set WAZUH_USER}" "${WAZUH_PASS:?set WAZUH_PASS}"
  tok="$(printf 'user = "%s:%s"\n' "$WAZUH_USER" "$WAZUH_PASS" |
    curl -sSk --max-time 20 -K - -X POST "$WAZUH_URL/security/user/authenticate?raw=true")"
  [ -n "$tok" ] || { echo "misp-cdb: API auth failed, abort" >&2; exit 1; }
}
if [ "${API_UPLOAD:-1}" = 1 ]; then
  api_token
  res="$(curl -sSk --max-time 120 -H "Authorization: Bearer $tok" -H 'Content-Type: application/octet-stream' \
    -H 'Expect:' -X PUT --data-binary @"$TMP/cdb" "$WAZUH_URL/lists/files/$(basename "$OUT")?overwrite=true")"
  [ "$(printf '%s' "$res" | jq -r '.error // 1')" = 0 ] || { echo "misp-cdb: API upload failed: $(printf '%s' "$res" | jq -c '{error,message,detail}')" >&2; exit 1; }
  cmp -s "$TMP/cdb" "$OUT" || { echo "misp-cdb: list on disk differs after API upload, abort" >&2; exit 1; }
  echo "misp-cdb: updated $count entries via API"
else
  install -o wazuh -g wazuh -m 0660 "$TMP/cdb" "$OUT.new"
  mv -f "$OUT.new" "$OUT"
  echo "misp-cdb: updated $count entries"
fi
if [ "${RELOAD:-0}" = 1 ]; then
  # Workers apply the reload after the integrity sync that delivers the new list; the wait
  # keeps a sync already in progress from reloading them with the old copy.
  sleep "${SYNC_WAIT:-120}"
  scope=manager
  if /var/ossec/bin/cluster_control -l >/dev/null 2>&1; then scope=cluster; fi
  api_token
  res="$(curl -sSk --max-time 300 -H "Authorization: Bearer $tok" -X PUT "$WAZUH_URL/$scope/analysisd/reload")"
  [ "$(printf '%s' "$res" | jq -r '.error // 1')" = 0 ] || { echo "misp-cdb: ruleset reload failed: $(printf '%s' "$res" | jq -c '{error,message,detail}')" >&2; exit 1; }
  echo "misp-cdb: ruleset reloaded ($scope)"
fi
