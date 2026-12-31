#!/usr/bin/env bash
# Wazuh logs backup & shipper: verify, copy, publish atomically, delete the source last.
#
# Order per file:
#   1. candidate: *.gz older than WLB_MIN_AGE_MIN minutes and held open by no process
#   2. gzip -t on the source; a file that fails stays where it is (never deleted)
#   3. rsync straight from the source into a temp file in the NFS dir, fsync, rename
#      (rsync's default temp-file + rename = atomic publish, no partial file under
#      the final name)
#   4. verify the NFS copy: same size and same gzip trailer (CRC32 + ISIZE)
#   5. only then delete the source
#   A different file already under the target name (a manager restart reset the rotation
#   counter) is never overwritten: the new one goes next to it as <name>.r<mtime>.<ext>.gz.
# Any failure leaves the source in place; the next run retries it.
# alerts only, when WLB_LOCAL_KEEP_MIN > 0: a closed hourly file is copied to NFS as above from
# a staged gzip copy and stays on the node until the NFS copy is that old; it is deleted only
# after both decompress to the same bytes. A file wazuh-monitord gzipped at day change is
# recognised as delivered by its gzip trailer (CRC32 + size of the content), not shipped twice.
# Every outcome is one "wazuh-backup: <EVENT> key=value ..." line in LOGFILE.

set -o errexit
set -o nounset
set -o pipefail

if [[ "${1-}" == "debug" || "${1-}" == "--debug" ]]; then
  set -o xtrace
fi

# === CONFIGURATION ===
HOSTNAME="$(hostname -s)"
LOGROOT="${WLB_LOGROOT:-/var/ossec/logs/alerts}"
ARHROOT="${WLB_ARHROOT:-/var/ossec/logs/archives}"
SRC_PREFIX="${WLB_SRC_PREFIX:-/var/ossec/logs/}"   # relative paths are computed against this
TARGET="${WLB_TARGET:-}"              # directory on the mounted share, required
FAILED_DIR="/var/tmp/wazuh-failures"              # legacy failure queue, drained if anything is left in it
EMAIL=""                 # set to alert recipient, or leave empty to disable email
LOGFILE="${WLB_LOGFILE:-/var/log/wazuh-backup.log}"
MAX_RETRIES=3
RETRY_INTERVAL=10        # seconds between retries
LOCKFILE="${WLB_LOCKFILE:-/var/lock/wazuh-backup.lock}"
VAR_FILL_GUARD_PCT=90
MIN_AGE_MIN=2          # a .gz younger than this may still be written
LOCAL_KEEP_MIN="${WLB_LOCAL_KEEP_MIN:-1440}"   # alerts kept on the node; 0 = none
STAGE_DIR="${WLB_STAGE_DIR:-/var/ossec/tmp/wlb-stage}"   # gzip copies of kept alerts files on their way to NFS

# per-run counters, reported in the RUN line
N_SHIPPED=0; N_CORRUPT=0; N_FAILED=0; N_CONFLICT=0; N_OPEN=0
N_KEPT=0; N_EXPIRED=0; N_UNDELIVERED=0

# === INIT ===
mkdir -p "$(dirname "$LOGFILE")"
touch "$LOGFILE"
chmod 600 "$LOGFILE"

# Acquire a non-blocking lock to avoid concurrent runs
exec {LOCKFD}<> "$LOCKFILE" || true
if ! flock -n "$LOCKFD"; then
  echo "[$(date +'%F %T')] wazuh-backup: LOCKED host=${HOSTNAME} lock=${LOCKFILE} another run holds the lock, exiting" | tee -a "$LOGFILE"
  exit 0
fi
trap 'flock -u "$LOCKFD" 2>/dev/null || true' EXIT

log() {
  local msg="[$(date +'%Y-%m-%d %H:%M:%S')] $*"
  echo "$msg" | tee -a "$LOGFILE"
}

# One machine-readable event line: EVENT then key=value pairs (Wazuh decodes these).
event() {
  local name="$1"; shift
  log "wazuh-backup: ${name} host=${HOSTNAME} $*"
}

notify_error() {
  local msg="$1"
  log "ERROR: $msg"
  if [[ -n "${EMAIL}" ]] && command -v mail >/dev/null 2>&1; then
    printf "%s\n" "ERROR on ${HOSTNAME}: ${msg}" | mail -s "$HOSTNAME - Backup Failed" "$EMAIL" || true
  fi
}

require_tools() {
  local t
  for t in rsync fuser gzip; do
    if ! command -v "$t" >/dev/null 2>&1; then
      event NOT_RUN "reason=missing_tool tool=${t}"
      notify_error "${t} is not installed, aborting."
      exit 1
    fi
  done
}

# /var fill guard: the sources stay on /var until shipped, so a long outage fills it.
var_has_room() {
  local used
  used="$(df --output=pcent /var 2>/dev/null | tail -1 | tr -dc '0-9')"
  [[ -z "$used" ]] && return 0
  if [[ "$used" -ge "$VAR_FILL_GUARD_PCT" ]]; then
    event VAR_FULL "used_pct=${used} guard_pct=${VAR_FILL_GUARD_PCT}"
    notify_error "/var at ${used}% (>= ${VAR_FILL_GUARD_PCT}%)."
    return 1
  fi
  return 0
}

# Mount point that holds the nearest existing directory of a path
mount_of() {
  local dir="$1"
  while ! timeout 60 test -d "$dir"; do dir="$(dirname "$dir")"; done
  timeout 60 stat -c %m -- "$dir"
}

check_nfs_mounted() {
  if [[ "$TARGET" != /* ]]; then
    event NOT_RUN "reason=no_target"
    notify_error "WLB_TARGET is not set to an absolute path, aborting."
    exit 1
  fi
  # With the share not mounted, mkdir would create the target on a local disk and the sources
  # would be deleted. The target has to be on a mount of its own.
  if [[ "$(mount_of "$TARGET")" == / || "$(mount_of "$TARGET")" == "$(mount_of "$SRC_PREFIX")" ]]; then
    event NFS_UNAVAILABLE "target=${TARGET} reason=not_mounted"
    notify_error "Target '$TARGET' is on the local disk - the share is not mounted."
    exit 1
  fi
  # Ensure target dir exists and is writable; if NFS stale/unmounted, fail fast.
  # timeout: a hung soft mount must not hold the lock for the whole retry period.
  if ! timeout 60 mkdir -p "$TARGET" 2>/dev/null || ! timeout 60 test -w "$TARGET"; then
    event NFS_UNAVAILABLE "target=${TARGET}"
    notify_error "Target '$TARGET' not accessible or not writable - NFS may be stale or unmounted."
    exit 1
  fi
}

# Roots whose files leave the node as soon as they are on NFS.
ship_roots=("$LOGROOT" "$ARHROOT")
[[ "$LOCAL_KEEP_MIN" -gt 0 ]] && ship_roots=("$ARHROOT")

compress_logs() {
  # Compress plain log files older than 1 minute; keep hot files uncompressed for producers.
  # Skip files any process holds open (wazuh-analysisd writer, filebeat reader) and
  # files with more than one hard link (the current hourly file is linked as alerts.json).
  find "${ship_roots[@]}" -type f \( -name "*.json" -o -name "*.log" \) \
       ! -name "alerts.json" ! -name "alerts.log" \
       ! -name "archives.json" ! -name "archives.log" \
       -links 1 -mmin +1 \
       -exec sh -c 'for f; do fuser -s "$f" 2>/dev/null || gzip -f "$f"; done' _ {} + || true
}

# gzip trailer: last 8 bytes = CRC32 + uncompressed size mod 2^32, as hex.
gz_trailer() {
  tail -c 8 -- "$1" | od -An -tx1 | tr -d ' \n'
}

# Same size, same gzip trailer and same bytes. Args: source, other, source size, source trailer.
same_file() {
  [[ "$(stat -c %s -- "$2")" == "$3" && "$(gz_trailer "$2")" == "$4" ]] && cmp -s -- "$1" "$2"
}

# Ship one verified file. Returns 0 when the source was delivered and removed.
# relative_path is passed in by the caller, never reconstructed from a fixed prefix.
ship_file() {
  local source="$1"
  local relative_path="$2"
  local target_path="${TARGET}/${relative_path}"
  local target_dir size trailer attempt

  [[ -f "$source" ]] || return 0

  # 2) integrity of the source; a damaged file is kept where it is, for an operator
  if ! gzip -t -- "$source" 2>/dev/null; then
    N_CORRUPT=$((N_CORRUPT + 1))
    event SOURCE_CORRUPT "file=${relative_path} size=$(stat -c %s -- "$source") action=kept_in_place"
    return 1
  fi
  size="$(stat -c %s -- "$source")"
  trailer="$(gz_trailer "$source")"
  target_dir="$(dirname "$target_path")"
  mkdir -p "$target_dir"

  # A file already on NFS under this name: identical means delivered by an earlier run
  # that stopped before deleting the source; different means never overwrite it. The usual
  # cause is a manager restart: it resets the rotation counter, so a later segment of the
  # same day gets the name of an earlier one. Such a file is stored next to it as
  # <name>.r<source mtime>.<ext>.gz; the mtime is fixed for a given segment, so a retry
  # finds the same name, and a different segment of the same name gets another one.
  local stored_rel="$relative_path" note=""
  if [[ -e "$target_path" ]]; then
    if same_file "$source" "$target_path" "$size" "$trailer"; then
      rm -f -- "$source"
      N_SHIPPED=$((N_SHIPPED + 1))
      event SHIPPED "file=${relative_path} size=${size} note=already_on_target"
      return 0
    fi
    local stem="${relative_path%.gz}"
    stored_rel="${stem%.*}.r$(stat -c %Y -- "$source").${stem##*.}.gz"
    note=" stored_as=${stored_rel} note=renamed"
    # the same content under any earlier .r name counts as delivered (no second copy)
    local sib
    for sib in "${TARGET}/${stem%.*}".r*."${stem##*.}".gz; do
      [[ -e "$sib" ]] || continue
      if same_file "$source" "$sib" "$size" "$trailer"; then
        rm -f -- "$source"
        N_SHIPPED=$((N_SHIPPED + 1))
        event SHIPPED "file=${relative_path} size=${size} stored_as=${sib#"$TARGET"/} note=already_on_target"
        return 0
      fi
    done
    target_path="${TARGET}/${stored_rel}"
    if [[ -e "$target_path" ]]; then
      # same name, same second, different content: never overwrite, keep the source
      N_CONFLICT=$((N_CONFLICT + 1))
      event TARGET_CONFLICT "file=${stored_rel} size=${size} target_size=$(stat -c %s -- "$target_path") action=kept_both"
      return 1
    fi
  fi

  # 3) copy into a temp file in the target dir, fsync, rename (rsync default, no --inplace/--partial)
  attempt=1
  while [[ $attempt -le $MAX_RETRIES ]]; do
    if rsync -a --fsync --chmod=ugo=r -- "$source" "$target_path" >>"$LOGFILE" 2>&1; then
      # 4) verify what landed on NFS before touching the source
      if [[ "$(stat -c %s -- "$target_path" 2>/dev/null)" == "$size" && "$(gz_trailer "$target_path")" == "$trailer" ]]; then
        # 5) delete the source last
        rm -f -- "$source"
        N_SHIPPED=$((N_SHIPPED + 1))
        event SHIPPED "file=${relative_path} size=${size} attempt=${attempt}${note}"
        return 0
      fi
      # the copy on NFS does not match: leave it there (never delete an archive) and keep the source
      N_FAILED=$((N_FAILED + 1))
      event VERIFY_FAILED "file=${relative_path} size=${size} target_size=$(stat -c %s -- "$target_path" 2>/dev/null || echo none) action=kept_source${note}"
      return 1
    fi
    log "Warning: rsync failed for ${relative_path} (attempt $attempt)"
    sleep "$RETRY_INTERVAL"
    attempt=$((attempt + 1))
  done
  N_FAILED=$((N_FAILED + 1))
  event TRANSFER_FAILED "file=${relative_path} size=${size} attempts=${MAX_RETRIES} action=kept_source"
  notify_error "FAILED: Could not send ${relative_path} after ${MAX_RETRIES} attempts, source kept"
  return 1
}

# Files left in the legacy failure queue are shipped the same way.
# Its paths mirror the log tree, so relative_path round-trips. Nothing is pruned.
drain_failure_queue() {
  local f
  [[ -d "$FAILED_DIR" ]] || return 0
  while IFS= read -r -d '' f; do
    ship_file "$f" "${f#"$FAILED_DIR"/}" || true
  done < <(find "$FAILED_DIR" -type f -print0)
}

# 1) candidates: old enough and closed. A file still open is counted and left for the next run.
collect_and_ship_gz() {
  local f
  N_OPEN=0   # both passes see the same open files: report the last one
  while IFS= read -r -d '' f; do
    # psmisc fuser has no "--" (it then exits 1, read as "not open"); paths here are absolute
    if fuser -s "$f" 2>/dev/null; then
      N_OPEN=$((N_OPEN + 1))
      continue
    fi
    ship_file "$f" "${f#"$SRC_PREFIX"}" || true
  done < <(find "${ship_roots[@]}" -type f -name "*.gz" -mmin +"$MIN_AGE_MIN" -print0)
}

# Print the NFS copy holding the content of a local alerts file, or fail. Args: file, gz name.
# A .gz matches on its trailer; a plain file on content size plus the mtime rsync preserved.
delivered_copy() {
  local file="$1" rel="$2" stem copy
  stem="${rel%.gz}"
  for copy in "${TARGET}/${rel}" "${TARGET}/${stem%.*}".r*."${stem##*.}".gz; do
    [[ -f "$copy" ]] || continue
    if [[ "$file" == *.gz ]]; then
      [[ "$(gz_trailer "$copy")" == "$(gz_trailer "$file")" ]] || continue
    else
      [[ "$(stat -c %Y -- "$copy")" == "$(stat -c %Y -- "$file")" ]] || continue
      [[ "$(tail -c 4 -- "$copy" | od -An -tu4 | tr -d ' ')" == "$(( $(stat -c %s -- "$file") % 4294967296 ))" ]] || continue
    fi
    printf '%s\n' "$copy"
    return 0
  done
  return 1
}

# One closed alerts file: make sure NFS has it, delete it locally once the copy is old enough.
keep_alerts_file() {
  local file="$1" rel copy staged
  rel="${file#"$SRC_PREFIX"}"
  [[ "$rel" == *.gz ]] || rel="${rel}.gz"
  if ! copy="$(delivered_copy "$file" "$rel")"; then
    staged="${STAGE_DIR}/${rel}"
    mkdir -p "$(dirname "$staged")"
    if [[ "$file" == *.gz ]]; then
      cp -p -- "$file" "$staged" || { rm -f -- "$staged"; N_UNDELIVERED=$((N_UNDELIVERED + 1)); return 0; }
    else
      { gzip -c -- "$file" > "$staged" && touch -r "$file" -- "$staged"; } || { rm -f -- "$staged"; N_UNDELIVERED=$((N_UNDELIVERED + 1)); return 0; }
    fi
    ship_file "$staged" "$rel" || true
    rm -f -- "$staged"
    copy="$(delivered_copy "$file" "$rel")" || { N_UNDELIVERED=$((N_UNDELIVERED + 1)); return 0; }
  fi
  if (( $(date +%s) - $(stat -c %Y -- "$copy") < LOCAL_KEEP_MIN * 60 )); then
    N_KEPT=$((N_KEPT + 1))
    return 0
  fi
  # zcat -f passes a plain file through unchanged
  if cmp -s <(zcat -f -- "$copy") <(zcat -f -- "$file"); then
    rm -f -- "$file"
    N_EXPIRED=$((N_EXPIRED + 1))
  else
    N_FAILED=$((N_FAILED + 1))
    event VERIFY_FAILED "file=${rel} size=$(stat -c %s -- "$file") action=kept_source"
  fi
}

# Same candidates as compress_logs (closed, single link) plus the .gz monitord leaves behind.
keep_alerts() {
  local f
  [[ "$LOCAL_KEEP_MIN" -gt 0 ]] || return 0
  while IFS= read -r -d '' f; do
    if fuser -s "$f" 2>/dev/null; then
      N_OPEN=$((N_OPEN + 1))
      continue
    fi
    keep_alerts_file "$f"
  done < <(find "$LOGROOT" -type f \( \
             \( \( -name "*.json" -o -name "*.log" \) ! -name "alerts.json" ! -name "alerts.log" -links 1 -mmin +1 \) \
             -o \( -name "*.gz" -mmin +"$MIN_AGE_MIN" \) \) -print0)
}

main() {
  local start pending
  start="$(date +%s)"
  log "=== Starting Wazuh log backup on $HOSTNAME ==="
  require_tools
  var_has_room || true          # warn only: shipping is what frees /var
  check_nfs_mounted

  drain_failure_queue
  collect_and_ship_gz
  compress_logs
  collect_and_ship_gz
  keep_alerts

  pending=$(( $(find "${ship_roots[@]}" -type f -name "*.gz" | wc -l) + N_UNDELIVERED ))
  event RUN "shipped=${N_SHIPPED} corrupt=${N_CORRUPT} failed=${N_FAILED} conflict=${N_CONFLICT} open=${N_OPEN} pending=${pending} kept=${N_KEPT} expired=${N_EXPIRED} seconds=$(( $(date +%s) - start ))"
  log "=== Wazuh log backup completed. ==="
  # corrupt and conflict are standing states reported by events; a failed transfer fails the unit
  [[ $N_FAILED -eq 0 ]]
}

main
