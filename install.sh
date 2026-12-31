#!/usr/bin/env bash
# Installs the rules, decoders and CDB lists from this repository on a Wazuh 4.x manager.
# The new ruleset is tested in a temporary copy first and every changed file is backed up. If a later
# step fails or is interrupted, the manager goes back to its previous state. See docs/INSTALL.md.
# shellcheck disable=SC2015

set -uo pipefail
shopt -u patsub_replacement 2>/dev/null || true
umask 027

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
OSSEC=/var/ossec
CONF="$(readlink -f "$OSSEC/etc/ossec.conf" 2>/dev/null || echo "$OSSEC/etc/ossec.conf")"
STATE="$OSSEC/backup/wazuh-rules-4"
LAST="$STATE/last"      # the files as this set last installed them, under their full paths

# What every placeholder contains. Stops a mistyped site.conf line from rewriting ordinary rule text.
PLACEHOLDER='EXAMPLE|[Ee]xample|svc-|\(\?!XX|192\.0\.2\.|198\.51\.100\.|203\\?\.0\\?\.113|2001:db8|00:00:5e:00:53'

ASSUME_YES=false
DRY_RUN=false
RESTART=true
WITH_INTEGRATIONS=false
WITH_GROUPS=false
ROLLBACK_DIR=""
SITE_CONF=""

PART=.wr4-part          # suffix of a file that is being written
STAGE=""                # temporary directory
NEW=""                  # inside it: every file to install, under its full path
BACKUP=""
UNDO_ON_SIGNAL=false
RESTARTED=false
RUNNING=""
BASELINE=""

usage() {
    cat <<'USAGE'
Usage: sudo ./install.sh [options]

  -y, --yes               do not ask for confirmation
  -n, --dry-run           show what would change, change nothing
      --site-conf FILE    placeholder values for rules and decoders (default: site.conf next to
                          this script, then the one used last time)
      --with-integrations copy integration scripts and systemd units; nothing is enabled
      --with-agent-groups create the missing agent groups from agents/groups
      --no-restart        validate the ruleset, but leave the restart to you
      --rollback [DIR]    undo the last installation, or everything back to the backup in DIR
  -d, --debug             trace every command
  -h, --help              show this help
USAGE
}

log()  { printf '%s INFO  %s\n' "$(date '+%F %T')" "$*"; }
warn() { printf '%s WARN  %s\n' "$(date '+%F %T')" "$*" >&2; }
err()  { printf '%s ERROR %s\n' "$(date '+%F %T')" "$*" >&2; }
die()  { err "$*"; exit 1; }

cleanup() {
    if [[ -n "$STAGE" && "$STAGE" == /tmp/wazuh-rules-4.* && -d "$STAGE" ]]; then
        rm -r -- "$STAGE"
    fi
}

ignore_signals() { trap '' INT TERM HUP PIPE; }

on_signal() {
    ignore_signals
    [[ "$UNDO_ON_SIGNAL" == false ]] || undo "Interrupted"
    err "Interrupted"
    exit 130
}

trap cleanup EXIT
trap on_signal INT TERM HUP PIPE

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -y|--yes) ASSUME_YES=true ;;
            -n|--dry-run) DRY_RUN=true ;;
            --site-conf)
                [[ $# -ge 2 ]] || die "--site-conf needs a file"
                SITE_CONF="$2"; shift ;;
            --with-integrations) WITH_INTEGRATIONS=true ;;
            --with-agent-groups) WITH_GROUPS=true ;;
            --no-restart) RESTART=false ;;
            --rollback)
                ROLLBACK_DIR=latest
                if [[ $# -ge 2 && "$2" != -* ]]; then ROLLBACK_DIR="$2"; shift; fi ;;
            -d|--debug) set -x ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "Unknown option: $1" ;;
        esac
        shift
    done
}

check_environment() {
    (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 404 )) || die "bash 4.4 or newer is required"
    [[ "$EUID" -eq 0 ]] || die "Run this script as root"
    local tool version cluster
    for tool in awk grep sed find sort install cmp comm mktemp sha256sum; do
        command -v "$tool" >/dev/null || die "Missing command: $tool"
    done
    [[ -x "$OSSEC/bin/wazuh-analysisd" && -f "$CONF" ]] || die "No Wazuh manager found in $OSSEC"
    version="$("$OSSEC/bin/wazuh-control" info 2>/dev/null | sed -n 's/^WAZUH_VERSION="v\{0,1\}\([^"]*\)".*/\1/p')"
    case "$version" in
        4.14.*) log "Wazuh manager $version" ;;
        4.*) warn "Wazuh manager $version: this set was tested on 4.14 only" ;;
        *) die "Wazuh ${version:-unknown version}: this set needs Wazuh 4.x" ;;
    esac
    cluster="$(without_comments "$CONF" | tr -d '[:space:]' | grep -oE '<cluster>.*</cluster>')"
    if [[ "$cluster" == *'<node_type>worker</node_type>'* && "$cluster" != *'<disabled>yes</disabled>'* ]]; then
        die "This is a cluster worker: run the installer on the master, see docs/INSTALL.md"
    fi
}

# Two runs at the same time would mix up their backups.
take_lock() {
    command -v flock >/dev/null || return 0
    exec 9< "$OSSEC/etc" || die "Cannot open $OSSEC/etc"
    flock -n 9 || die "Another installation is running"
}

# XML files without comments, so that a commented-out line does not count as present
without_comments() {
    awk 'FNR == 1 { inside = 0 } {
        line = $0; out = ""
        while (length(line)) {
            if (inside) { i = index(line, "-->"); if (!i) break; line = substr(line, i + 3); inside = 0 }
            else { i = index(line, "<!--"); if (!i) { out = out line; break } out = out substr(line, 1, i - 1); line = substr(line, i + 4); inside = 1 }
        }
        print out
    }' "$@"
}

# ---- staging: everything is prepared under $NEW ---------------------------------------------

stage_file() {  # SOURCE DEST
    mkdir -p "$(dirname "$NEW$2")" && cat -- "$1" > "$NEW$2" || die "Cannot write to $STAGE"
}

stage_ruleset() {
    local kind file name dup
    STAGE="$(mktemp -d /tmp/wazuh-rules-4.XXXXXX)" && chmod 0711 "$STAGE" || die "Cannot create a directory in /tmp"
    NEW="$STAGE/new"
    : > "$STAGE/remove.txt"
    for kind in rules decoders; do
        dup="$(find "$REPO/$kind" -type f -name '*.xml' | sed 's#.*/##' | sort | uniq -d)"
        [[ -z "$dup" ]] || die "Two files share a name in $kind: $dup"
        while IFS= read -r file; do
            name="${file##*/}"
            [[ ! -e "$OSSEC/ruleset/$kind/$name" ]] || die "$name is also a stock Wazuh file name"
            stage_file "$file" "$OSSEC/etc/$kind/$name"
        done < <(find "$REPO/$kind" -type f -name '*.xml')
    done
    [[ -d "$NEW$OSSEC/etc/rules" && -d "$NEW$OSSEC/etc/decoders" ]] || die "No rule or decoder files in $REPO"
}

# site.conf holds PLACEHOLDER=value lines. Both sides are literal text; longer placeholders go
# first, so EXAMPLE-SQL01 is replaced before EXAMPLE. Every match becomes a numbered token before
# any value is written, so a value is never taken for another placeholder.
apply_site_conf() {
    if [[ -z "$SITE_CONF" && -f "$REPO/site.conf" ]]; then SITE_CONF="$REPO/site.conf"; fi
    if [[ -z "$SITE_CONF" && -f "$STATE/site.conf" ]]; then
        SITE_CONF="$STATE/site.conf"
        log "No site.conf next to the script: using the values from the last installation"
    fi
    if [[ -z "$SITE_CONF" ]]; then
        warn "No site.conf: placeholders stay in the rules, see docs/CUSTOMISATION.md"
        return
    fi
    [[ -r "$SITE_CONF" ]] || die "Cannot read $SITE_CONF"
    # Read once: the file can be a pipe.
    cat -- "$SITE_CONF" > "$STAGE/site.conf" || die "Cannot write to $STAGE"
    local line key value file text i
    local -a files values=()
    while IFS= read -r line; do
        key="${line%%=*}"; value="${line#*=}"
        [[ "$line" == *=* && -n "$key" && -n "$value" ]] || die "site.conf: expected PLACEHOLDER=value, got: $line"
        [[ "$key" =~ $PLACEHOLDER ]] || die "site.conf: not a placeholder of this set: $key"
        mapfile -t files < <(grep -rlF -- "$key" "$NEW")
        [[ ${#files[@]} -gt 0 ]] || die "site.conf: placeholder not found: $key"
        for file in "${files[@]}"; do
            text="$(<"$file")"
            printf '%s\n' "${text//"$key"/$'\001'${#values[@]}$'\002'}" > "$file" || die "Cannot write to $STAGE"
        done
        values+=("$value")
    done < <(tr -d '\r' < "$STAGE/site.conf" | grep -vE '^[[:space:]]*(#|$)' | awk '{ i = index($0, "="); print (i ? i : 0) "\t" $0 }' | sort -rn -k1,1 | cut -f2-)
    while IFS= read -r file; do
        text="$(<"$file")"
        for i in "${!values[@]}"; do text="${text//$'\001'$i$'\002'/"${values[$i]}"}"; done
        printf '%s\n' "$text" > "$file" || die "Cannot write to $STAGE"
    done < <(grep -rlF -- $'\001' "$NEW")
    log "site.conf: ${#values[@]} placeholders filled in"
}

# lists/content: keys that are new in this set are added to a list that is already there, nothing is
# removed, and a key you deleted does not come back. lists/site: samples for lists you do not have.
stage_lists() {
    local file dest
    while IFS= read -r file; do
        dest="$OSSEC/etc/lists/${file#"$REPO"/lists/content/}"
        stage_file "$file" "$dest"
        mkdir -p "$(dirname "$STAGE/shipped$dest")" && cat "$file" > "$STAGE/shipped$dest" || die "Cannot write to $STAGE"
        [[ -f "$dest" ]] || continue
        awk -v last="$LAST$dest" '
            function key(l) { return match(l, /^"[^"]*"/) ? substr(l, 1, RLENGTH) : substr(l, 1, index(l ":", ":") - 1) }
            BEGIN { while ((getline l < last) > 0) known[key(l)] = 1 }
            FILENAME == ARGV[1] { if ($0 != "") print; known[key($0)] = 1; next }
            !(key($0) in known)' "$dest" "$file" > "$NEW$dest" || die "Cannot merge $dest"
    done < <(find "$REPO/lists/content" -type f)
    while IFS= read -r file; do
        dest="$OSSEC/etc/lists/${file#"$REPO"/lists/site/}"
        if [[ -e "$dest" ]]; then log "List kept as it is: ${dest##*/}"; else stage_file "$file" "$dest"; fi
    done < <(find "$REPO/lists/site" -type f)
}

# Adds the exclusions and list declarations from config/ossec-ruleset.xml that are missing. A line that
# an earlier installation added and you removed stays out.
stage_conf() {
    local active="$STAGE/active.conf" missing="$STAGE/missing.txt" line value tag removed=0
    without_comments "$CONF" > "$active" || die "Cannot write to $STAGE"
    for value in '<decoder_dir>ruleset/decoders</decoder_dir>' '<rule_dir>ruleset/rules</rule_dir>' \
                 '<decoder_dir>etc/decoders</decoder_dir>' '<rule_dir>etc/rules</rule_dir>'; do
        grep -qF "$value" "$active" || die "ossec.conf has no $value: merge config/ossec-ruleset.xml by hand first"
    done
    ! grep -qE '_dir>ruleset/.*</ruleset>' "$active" || die "ossec.conf has <ruleset> on one line: split it into one element per line first"
    : > "$missing"
    while IFS= read -r line; do
        value="${line#*>}"; value="${value%%<*}"
        tag="${line#*<}"; tag="${tag%%>*}"
        if grep -qF "<$tag>$value</$tag>" "$active" || grep -qF "<$tag>${value##*/}</$tag>" "$active"; then continue; fi
        line="<$tag>$value</$tag>"
        if grep -qxF -- "$line" "$STATE/ossec-lines.txt" 2>/dev/null; then removed=$((removed + 1)); continue; fi
        printf '%s\n' "$line" >> "$missing"
    done < <(grep -E '<(decoder_exclude|rule_exclude|list)>' "$REPO/config/ossec-ruleset.xml")
    [[ "$removed" -eq 0 ]] || warn "ossec.conf: $removed lines that you removed stay out, see docs/INSTALL.md to get them back"
    [[ -s "$missing" ]] || return 0
    cat "$STATE/ossec-lines.txt" "$missing" 2>/dev/null > "$STAGE/ossec-lines.txt"
    awk -v missing="$missing" '
        BEGIN { while ((getline l < missing) > 0) { if (l ~ /^<decoder_exclude>/) dec = dec "    " l "\n"; else rul = rul "    " l "\n" } }
        { print }
        !d && index($0, "<decoder_dir>ruleset/decoders</decoder_dir>") { printf "%s", dec; d = 1 }
        !r && index($0, "<rule_dir>ruleset/rules</rule_dir>") { printf "%s", rul; r = 1 }
    ' "$CONF" > "$STAGE/ossec.conf" || die "Cannot write to $STAGE"
    # The anchors could sit inside a comment; then the new lines would be inactive.
    without_comments "$STAGE/ossec.conf" > "$active"
    while IFS= read -r line; do
        grep -qF "$line" "$active" || die "Cannot add $line to ossec.conf: merge config/ossec-ruleset.xml by hand first"
    done < "$missing"
    stage_file "$STAGE/ossec.conf" "$CONF"
    log "ossec.conf: $(wc -l < "$missing" | tr -d ' ') lines to add to <ruleset>"
}

stage_integrations() {
    local file name dest
    while IFS= read -r file; do
        name="${file##*/}"
        case "$name" in
            *.service|*.timer) dest="/etc/systemd/system/$name" ;;
            rotate-entra-log.sh|wazuh-log-backup.sh) dest="/usr/local/bin/$name" ;;
            misp-blocklist-to-cdb.sh) dest="/usr/local/sbin/$name" ;;
            *.env.example) dest="$OSSEC/etc/${name%.example}"; [[ ! -e "$dest" ]] || continue ;;
            protected-prefixes.txt.example) dest="$OSSEC/integrations/${name%.example}"; [[ ! -e "$dest" ]] || continue ;;
            *) dest="$OSSEC/integrations/$name" ;;
        esac
        stage_file "$file" "$dest"
    done < <(find "$REPO/integrations" -type f ! -name '*.md' ! -name '*.pyc')
}

# Files from an earlier version of this set that are no longer part of it. Lists stay.
stage_retired() {
    [[ -d "$LAST" ]] || return 0
    local path
    while IFS= read -r path; do
        case "$path" in
            "$OSSEC"/etc/rules/*|"$OSSEC"/etc/decoders/*) ;;
            "$OSSEC"/integrations/*|/etc/systemd/*|/usr/local/*) [[ "$WITH_INTEGRATIONS" == true ]] || continue ;;
            *) continue ;;
        esac
        [[ ! -e "$NEW$path" && -e "$path" ]] || continue
        echo "$path" >> "$STAGE/remove.txt"
        cmp -s "$LAST$path" "$path" || warn "$path is no longer part of this set and was edited: it will be removed (a copy goes to the backup)"
    done < <(cd "$LAST" && find . -type f | sed 's/^\.//')
}

# ---- checks before any change --------------------------------------------------------------

rule_tags() { without_comments "$@" | tr '\n' ' ' | grep -oE '<rule[[:space:]][^>]*>'; }
only_ids()  { grep -oE "[[:space:]]id=[\"'][0-9]+" | grep -oE '[0-9]+' | sort -u; }
OVERWRITE="overwrite=[\"']yes"

# The sample local_rules.xml of Wazuh, without comments and white space
is_sample() {
    [[ "$(without_comments "$1" | tr -d '[:space:]')" == '<groupname="local,syslog,sshd,"><ruleid="100001"level="5"><if_sid>5716</if_sid><srcip>1.1.1.1</srcip><description>sshd:authenticationfailedfromIP1.1.1.1.</description><group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,</group></rule></group>' ]]
}

check_conflicts() {
    local path file ids="$STAGE/ids.txt" overlap conflicts=0
    # A file that this set did not install is yours, even when the name is the same.
    while IFS= read -r path; do
        case "$path" in "$CONF"|"$OSSEC"/etc/lists/*) continue ;; esac
        [[ -e "$path" ]] && ! cmp -s "$NEW$path" "$path" || continue
        if [[ ! -e "$LAST$path" ]]; then
            err "$path exists, differs, and was not installed by this set"
            conflicts=1
        elif ! cmp -s "$LAST$path" "$path"; then
            warn "$path was edited after the last installation and will be replaced (a copy goes to the backup)"
        fi
    done < <(staged_paths)

    # Wazuh uses only one of two rules with the same ID.
    rule_tags "$NEW$OSSEC"/etc/rules/*.xml | only_ids > "$ids"
    for file in "$OSSEC"/etc/rules/*.xml; do
        [[ -e "$file" && ! -L "$file" && ! -e "$NEW$file" && ! -e "$LAST$file" ]] || continue
        overlap="$(rule_tags "$file" | grep -vE "$OVERWRITE" | only_ids | grep -xF -f "$ids" | tr '\n' ' ')"
        if [[ -n "$overlap" ]] && is_sample "$file"; then
            log "${file##*/} holds only the sample rule of Wazuh (100001): it will be removed"
            echo "$file" >> "$STAGE/remove.txt"
        elif [[ -n "$overlap" ]]; then
            err "$file defines rule IDs that this set also uses: $overlap"
            conflicts=1
        fi
        overlap="$(rule_tags "$file" | grep -E "$OVERWRITE" | only_ids | grep -xF -f "$ids" | tr '\n' ' ')"
        [[ -z "$overlap" ]] || log "${file##*/} overwrites rules that this set defines or overwrites too, the later file name wins: $overlap"
    done
    [[ "$conflicts" -eq 0 ]] || die "Rename, renumber or remove these first. Nothing was changed. (Files of this set are recognised by $LAST.)"
}

# Messages of the engine test without time stamps, sorted, for comparing two runs
engine_messages() { grep -E 'WARNING|ERROR|CRITICAL' | sed -E 's/^.*(WARNING|ERROR|CRITICAL)/\1/' | sort -u; }

# Tests the ruleset; extra arguments go to wazuh-analysisd. Fails when the engine rejects it or
# reports an error that it did not report before the change. With STRICT=true, also when a rule is
# ignored because of a duplicate ID, a missing parent rule or a missing list.
validate() {
    local output new
    if ! output="$("$OSSEC/bin/wazuh-analysisd" -t "$@" 2>&1)"; then
        engine_messages <<< "$output" | grep -E '^(ERROR|CRITICAL)' >&2
        return 1
    fi
    new="$(comm -13 <(printf '%s\n' "$BASELINE") <(engine_messages <<< "$output"))"
    if grep -E '^(ERROR|CRITICAL)' <<< "$new" >&2; then return 1; fi
    [[ -n "$new" ]] || return 0
    warn "wazuh-analysisd -t: $(wc -l <<< "$new" | tr -d ' ') new warnings"
    printf '%s\n' "$new" | head -n 20 >&2
    ! { [[ "${STRICT:-false}" == true ]] && grep -qE '\((7612|7613|7616|7617|7619)\)' <<< "$new"; }
}

# Tests the new ruleset in a copy of the manager directory. In a cluster this matters, because files
# in etc/ are sent to the workers whether they are valid or not. The copy holds the ruleset, ossec.conf
# and the engine options, no other file from etc/. No link may stay in it: writing through one would
# change the original.
preflight() {
    local home="$STAGE/home" entry path link
    BASELINE="$("$OSSEC/bin/wazuh-analysisd" -t 2>&1)" || die "The current ruleset does not pass wazuh-analysisd -t: fix it first, or undo an interrupted installation with --rollback"
    BASELINE="$(engine_messages <<< "$BASELINE")"
    mkdir -p "$home/etc/shared" && cp -aL "$OSSEC/ruleset" "$home/" || die "Cannot copy the current ruleset to $STAGE"
    for entry in "$OSSEC"/etc/{rules,decoders,lists,internal_options.conf,local_internal_options.conf}; do
        [[ ! -e "$entry" ]] || cp -aH "$entry" "$home/etc/" || die "Cannot copy $entry to $STAGE"
    done
    # The engine skips a rule or decoder file that is a link, but reads a linked list.
    find "$home/etc/rules" "$home/etc/decoders" -type l -delete || die "Cannot write to $STAGE"
    while IFS= read -r link; do
        path="$OSSEC${link#"$home"}"
        rm -f -- "$link"
        [[ ! -e "$path" ]] || cp -aL "$path" "$link" || die "Cannot copy $path to $STAGE"
    done < <(find "$home/etc/lists" -type l)
    # Your own rules, decoders and lists in other places
    while IFS= read -r path; do
        [[ -e "$OSSEC/$path" && ! -e "$home/$path" ]] || continue
        mkdir -p "$(dirname "$home/$path")" && cp -aL "$OSSEC/$path" "$home/$path" || die "Cannot copy $OSSEC/$path to $STAGE"
    done < <(without_comments "$CONF" | sed -nE 's#.*<(rule_dir|decoder_dir|rule_include|decoder_include|list)[^>]*>[[:space:]]*([^/<][^<]*[^<[:space:]])[[:space:]]*</.*#\2#p')
    for entry in rules decoders lists; do
        [[ ! -d "$NEW$OSSEC/etc/$entry" ]] || cp -R "$NEW$OSSEC/etc/$entry" "$home/etc/" || die "Cannot write to $STAGE"
    done
    if [[ -e "$NEW$CONF" ]]; then cat "$NEW$CONF"; else cat "$CONF"; fi > "$home/etc/ossec.conf" || die "Cannot write to $STAGE"
    while IFS= read -r path; do
        [[ "$path" != "$OSSEC"/etc/* ]] || rm -f -- "$home${path#"$OSSEC"}"
    done < "$STAGE/remove.txt"
    chown -R wazuh:wazuh "$home"
    STRICT=true validate -D "$home" -c "$home/etc/ossec.conf" || die "The new ruleset does not work with this manager. Nothing was changed."
    log "wazuh-analysisd accepts the new ruleset"
}

# ---- changes -------------------------------------------------------------------------------

staged_paths() { find "$NEW" -type f | sort | while IFS= read -r file; do printf '%s\n' "${file#"$NEW"}"; done; }

# One line for each file that has to change: add, replace or remove, and the path
make_plan() {
    local path
    sed 's/^/remove  /' "$STAGE/remove.txt"
    while IFS= read -r path; do
        if [[ ! -e "$path" ]]; then echo "add     $path"
        elif [[ -L "$path" ]] || ! cmp -s "$NEW$path" "$path"; then echo "replace $path"; fi
    done < <(staged_paths)
}

# Enough room for the new files, the backup and the record of what was installed
check_space() {
    local need dir free
    need=$(( $(du -sk "$NEW" | cut -f1) * 4 + 10240 ))
    for dir in "$OSSEC/etc" "$STATE"; do
        free="$(df -Pk "$dir" | awk 'NR == 2 { print $4 }')"
        [[ "$free" -ge "$need" ]] || die "Not enough space for $dir: $((free / 1024)) MB free, $((need / 1024)) MB needed. Nothing was changed."
    done
}

# Copies a file into TREE/files under its full path. It appears there complete or not at all.
keep() {  # FILE TREE
    mkdir -p "$2/files$(dirname "$1")" && cp -pPT --remove-destination -- "$1" "$2/part" && mv -fT -- "$2/part" "$2/files$1"
}

# Remembers the current state of a file: a copy when it exists, a line in added.txt when it does not.
remember() {
    if [[ -e "$1" || -L "$1" ]]; then keep "$1" "$BACKUP"; else printf '%s\n' "$1" >> "$BACKUP/added.txt"; fi
}

make_parent() {
    local dir
    dir="$(dirname "$1")"
    [[ ! -d "$dir" ]] || return 0
    make_parent "$dir" || return 1
    [[ -z "$BACKUP" ]] || printf '%s\n' "$dir" >> "$BACKUP/dirs.txt" || return 1
    case "$dir" in
        "$OSSEC"/etc/*) install -d -o wazuh -g wazuh -m 0770 "$dir" ;;
        "$STATE"/*) install -d -m 0750 "$dir" ;;
        *) install -d -m 0755 "$dir" ;;
    esac
}

# Owner, group and mode follow from the place; ossec.conf and lists keep the ones they have. The new
# file is written next to the old one and then takes its place, so the old one is never half written.
put() {  # SOURCE DEST
    local -a as
    case "$2" in
        "$CONF") as=(-o root -g wazuh -m 0660) ;;
        "$OSSEC"/etc/*.env|"$OSSEC"/integrations/*.txt) as=(-o root -g wazuh -m 0640) ;;
        "$OSSEC"/etc/*) as=(-o wazuh -g wazuh -m 0660) ;;
        "$OSSEC"/integrations/*) as=(-o root -g wazuh -m 0750) ;;
        /etc/systemd/*) as=(-o root -g root -m 0644) ;;
        /usr/local/*) as=(-o root -g root -m 0755) ;;
        *) as=(-o root -g root -m 0640) ;;
    esac
    if [[ -f "$2" && ! -L "$2" && ( "$2" == "$CONF" || "$2" == "$OSSEC"/etc/lists/* ) ]]; then
        read -r -a as <<< "$(stat -c '-o %u -g %g -m %a' -- "$2")"
    fi
    remember "$2" && make_parent "$2" && install "${as[@]}" -T "$1" "$2$PART" && mv -fT -- "$2$PART" "$2"
}

# Stops a unit whose file is about to go. An enabled one is noted in DIR/units.txt. The word matters:
# is-enabled also succeeds for "static", a service that only its timer starts.
stop_unit() {  # FILE DIR
    [[ "$1" == /etc/systemd/system/* ]] && command -v systemctl >/dev/null || return 0
    if [[ -d "$2" && "$(systemctl is-enabled "${1##*/}" 2>/dev/null)" == enabled ]]; then echo "${1##*/}" >> "$2/units.txt"; fi
    systemctl disable --now "${1##*/}" >/dev/null 2>&1 || true
}

start_units() {  # DIR
    local unit
    [[ -f "$1/units.txt" ]] || return 0
    while IFS= read -r unit; do
        systemctl enable --now "$unit" >/dev/null 2>&1 || warn "Could not enable $unit"
    done < "$1/units.txt"
}

reload_units() { ! command -v systemctl >/dev/null || systemctl daemon-reload || true; }

apply_plan() {
    local action path source
    while read -r action path; do
        if [[ "$action" == remove ]]; then
            stop_unit "$path" "$BACKUP"
            remember "$path" && rm -f -- "$path" || return 1
            [[ ! -e "$LAST$path" ]] || { remember "$LAST$path" && rm -f -- "$LAST$path" || return 1; }
        else
            put "$NEW$path" "$path" || return 1
        fi
    done < "$STAGE/plan.txt"
    # What was installed, for the next run: your own edits show as a difference.
    while IFS= read -r path; do
        case "$path" in "$CONF"|*.env|*/protected-prefixes.txt) continue ;; esac
        source="$NEW$path"
        [[ ! -e "$STAGE/shipped$path" ]] || source="$STAGE/shipped$path"
        cmp -s "$source" "$LAST$path" || put "$source" "$LAST$path" || return 1
    done < <(staged_paths)
    if [[ -f "$STAGE/site.conf" ]] && ! cmp -s "$STAGE/site.conf" "$STATE/site.conf"; then
        put "$STAGE/site.conf" "$STATE/site.conf" || return 1
    fi
    [[ ! -f "$STAGE/ossec-lines.txt" ]] || put "$STAGE/ossec-lines.txt" "$STATE/ossec-lines.txt" || return 1
    reload_units
}

# Creates missing groups only: an existing group, default included, stays untouched.
apply_groups() {
    local dir group src mapped ok failed=""
    for dir in "$REPO"/agents/groups/*/; do
        group="$(basename "$dir")"
        if [[ -d "$OSSEC/etc/shared/$group" ]]; then
            warn "Agent group $group already exists: compare it with agents/groups/$group by hand"
            continue
        fi
        if [[ "$DRY_RUN" == true ]]; then echo "  create  agent group $group"; continue; fi
        [[ "$(running_daemons)" == *wazuh-analysisd* ]] || die "The rules are installed, but agent groups can only be created while the manager runs: start it and run $0 --with-agent-groups again"
        if ! "$OSSEC/bin/agent_groups" -a -g "$group" -q >/dev/null; then failed+=" $group"; continue; fi
        [[ -z "$BACKUP" ]] || echo "$group" >> "$BACKUP/groups.txt"
        ok=true
        install -o wazuh -g wazuh -m 0660 "$dir/agent.conf" "$OSSEC/etc/shared/$group/agent.conf" || ok=false
        while read -r mapped src; do
            [[ "$mapped" == "$group" ]] || continue
            install -o wazuh -g wazuh -m 0660 "$REPO/$src" "$OSSEC/etc/shared/$group/${src##*/}" || ok=false
        done < <(grep -v '^#' "$REPO/agents/groups/files.map")
        if [[ "$ok" == true ]]; then log "Agent group created: $group"; else failed+=" $group"; fi
    done
    [[ -z "$failed" ]] || die "The rules are installed, but these agent groups are missing or incomplete:$failed"
}

# ---- restart, rollback ---------------------------------------------------------------------

running_daemons() { "$OSSEC/bin/wazuh-control" status 2>/dev/null | sed -n 's/^\([a-z-]*\) is running.*/\1/p' | sort; }

# A daemon must not inherit the lock (descriptor 9) or ignored signals.
restart_manager() {
    RESTARTED=true
    if command -v systemctl >/dev/null && systemctl is-enabled --quiet wazuh-manager 2>/dev/null; then
        systemctl restart wazuh-manager
    else
        (trap - TERM HUP PIPE; exec "$OSSEC/bin/wazuh-control" restart) >/dev/null 9>&-
    fi
}

# Every daemon that ran before has to run again, and stay up.
health_check() {
    local missing="" stable=0
    for _ in $(seq 1 60); do
        missing="$(comm -23 <(printf '%s\n' "$RUNNING") <(running_daemons))"
        if [[ -z "$missing" ]]; then stable=$((stable + 1)); else stable=0; fi
        [[ "$stable" -lt 5 ]] || return 0
        sleep 2
    done
    err "Not running after the restart: ${missing//$'\n'/ }"
    tail -n 20 "$OSSEC/logs/ossec.log" >&2
    return 1
}

# A manager that was stopped before stays stopped.
check_running() {
    RUNNING="$(running_daemons)"
    if [[ "$RESTART" == true && "$RUNNING" != *wazuh-analysisd* ]]; then
        warn "The manager is not running and will not be started"
        RESTART=false
    fi
}

# Every path that a backup covers
backup_paths() {
    [[ ! -f "$1/added.txt" ]] || cat "$1/added.txt"
    [[ ! -d "$1/files" ]] || (cd "$1/files" && find . \( -type f -o -type l \) | sed 's/^\.//' | sort)
}

# Same content, owner and mode, or the same link
same_file() {
    if [[ -L "$1" || -L "$2" ]]; then [[ -L "$1" && -L "$2" && "$(readlink -- "$1")" == "$(readlink -- "$2")" ]]; return; fi
    cmp -s -- "$1" "$2" && [[ "$(stat -c '%u %g %a' -- "$1")" == "$(stat -c '%u %g %a' -- "$2")" ]]
}

# Copies back a tree saved under full paths. Goes on after a file that cannot be replaced and fails at
# the end. -P keeps a symbolic link a link.
copy_back() {
    local path failed=false
    [[ -d "$1" ]] || return 0
    while IFS= read -r path; do
        rm -f -- "$path$PART"
        ! same_file "$1$path" "$path" || continue
        if make_parent "$path" && cp -pPT -- "$1$path" "$path$PART" && mv -fT -- "$path$PART" "$path"; then
            drop_compiled "$path"
        else
            rm -f -- "$path$PART"
            err "Cannot restore $path"
            failed=true
        fi
    done < <(cd "$1" && find . \( -type f -o -type l \) | sed 's/^\.//')
    [[ "$failed" == false ]]
}

# Wazuh compiles a list again only when the text file is newer than its .cdb file, which a restored
# file is not. Without the .cdb file it is always compiled again, by the next start or by -t.
drop_compiled() {
    [[ "$1" != "$OSSEC"/etc/lists/* ]] || rm -f -- "$1.cdb"
}
compile_lists() { "$OSSEC/bin/wazuh-analysisd" -t >/dev/null 2>&1; }

# Old files first: when one of them cannot be put back, nothing is removed and the set stays usable.
restore() {
    local dir="$1" path failed=false
    copy_back "$dir/files" || return 1
    if [[ -f "$dir/added.txt" ]]; then
        while IFS= read -r path; do
            stop_unit "$path" "$dir/undone"
            rm -f -- "$path" "$path$PART" || failed=true
            drop_compiled "$path"
        done < "$dir/added.txt"
    fi
    [[ "$failed" == false ]] || return 1
    # Directories made by the installer, the deepest first; one with your files in it stays
    if [[ -f "$dir/dirs.txt" ]]; then
        while IFS= read -r path; do rmdir -- "$path" 2>/dev/null; done < <(sort -r "$dir/dirs.txt")
    fi
    reload_units
    start_units "$dir"
    if [[ -f "$dir/groups.txt" ]]; then
        warn "Agent groups created by the installer are kept: $(tr '\n' ' ' < "$dir/groups.txt")"
    fi
}

undo() {
    ignore_signals
    UNDO_ON_SIGNAL=false
    err "$1. Restoring the previous state from $BACKUP"
    restore "$BACKUP" || die "The restore failed. Remove the cause and run $0 --rollback. The original files are in $BACKUP/files, see docs/INSTALL.md"
    touch "$BACKUP/rolled-back"
    compile_lists || warn "wazuh-analysisd -t reports an error, check it before the next restart"
    if [[ "$RESTARTED" == true ]]; then
        restart_manager && health_check || die "The manager did not come back. Check $OSSEC/logs/ossec.log"
    fi
    die "The installation was undone"
}

# Keeps the current version of everything a rollback is about to change.
save_undone() {
    local dir="$1" path changed old
    if [[ -e "$dir/undone" ]]; then
        old="$dir/undone-$(date -u '+%Y%m%d-%H%M%S')"
        mv -T -- "$dir/undone" "$old" || return 1
        warn "An earlier rollback did not finish. The files from before it are in $old/files"
    fi
    mkdir "$dir/undone" || return 1
    while IFS= read -r path; do
        if [[ -e "$path" || -L "$path" ]]; then
            keep "$path" "$dir/undone" || return 1
        else
            printf '%s\n' "$path" >> "$dir/undone/missing.txt" || return 1
        fi
    done < <(backup_paths "$dir")
    # After an unfinished rollback the difference would be its work, not yours.
    [[ -f "$dir/installed.sha256" && -z "${old:-}" ]] || return 0
    changed="$(sha256sum -c --quiet "$dir/installed.sha256" 2>/dev/null | sed -n 's/: FAILED$//p')"
    [[ -z "$changed" ]] || warn "Changed after the installation, your versions are in $dir/undone/files:"$'\n'"$changed"
}

# Takes back a rollback that did not work out.
redo() {
    local dir path
    for dir in "$@"; do
        [[ -d "$dir/undone" ]] || continue
        if ! copy_back "$dir/undone/files"; then
            err "The files from before the rollback are in $dir/undone/files"
            continue
        fi
        if [[ -f "$dir/undone/missing.txt" ]]; then
            while IFS= read -r path; do stop_unit "$path" ""; rm -f -- "$path"; done < "$dir/undone/missing.txt"
        fi
        reload_units
        start_units "$dir/undone"
        rm -r -- "$dir/undone"
    done
    compile_lists || true
}

run_rollback() {
    local dir path target=""
    local -a undo_dirs=() redo_dirs=()
    [[ "$ROLLBACK_DIR" == latest ]] || target="$(cd "$ROLLBACK_DIR" 2>/dev/null && pwd -P)" || die "No such directory: $ROLLBACK_DIR"
    # Newest first, down to the requested one: a backup only fits the state right after it was made.
    [[ "$DRY_RUN" == true ]] || take_lock
    while IFS= read -r dir; do
        undo_dirs+=("$dir")
        [[ -n "$target" && ! "$dir" -ef "$target" ]] || { target=found; break; }
    done < <(find "$STATE" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' ! -exec test -e '{}/rolled-back' \; -print 2>/dev/null | sort -r)
    [[ "$target" == found ]] || die "No backup to go back to${target:+: $target is not one, or it was undone already}"

    log "To undo, newest first: ${undo_dirs[*]##*/}"
    if [[ "$DRY_RUN" == true ]]; then
        for dir in "${undo_dirs[@]}"; do
            while IFS= read -r path; do
                [[ "$path" != "$STATE"/* ]] || continue
                if [[ -e "$dir/files$path" || -L "$dir/files$path" ]]; then echo "  restore $path"; else echo "  remove  $path"; fi
            done < <(backup_paths "$dir")
        done
        log "Dry run: nothing was changed"
        return
    fi
    confirm "Restore the state from before ${undo_dirs[-1]##*/}$([[ "$RESTART" == false ]] || echo ' and restart the manager')?"
    check_running
    BASELINE="$("$OSSEC/bin/wazuh-analysisd" -t 2>&1 | engine_messages)"
    ignore_signals
    for dir in "${undo_dirs[@]}"; do
        redo_dirs=("$dir" "${redo_dirs[@]}")
        if ! save_undone "$dir" || ! restore "$dir"; then
            redo "${redo_dirs[@]}"
            die "The rollback failed and was taken back. Remove the cause and run it again, see docs/INSTALL.md"
        fi
    done
    if ! validate; then
        redo "${redo_dirs[@]}"
        die "The restored ruleset does not pass wazuh-analysisd -t, so the rollback was taken back"
    fi
    for dir in "${undo_dirs[@]}"; do touch "$dir/rolled-back"; done
    if [[ "$RESTART" == true ]]; then
        restart_manager
        trap on_signal INT TERM HUP PIPE
        health_check || die "The manager did not come back. Check $OSSEC/logs/ossec.log"
    fi
    log "Restored. The replaced files are in ${undo_dirs[0]}/undone"
}

confirm() {
    [[ "$ASSUME_YES" == false ]] || return 0
    local answer
    read -r -p "$1 (y/n) " answer || die "No answer. Use --yes to skip the question"
    [[ "$answer" == [Yy]* ]] || { log "Nothing was changed"; exit 0; }
}

check_interrupted() {
    local dir
    for dir in "$STATE"/[0-9]*/; do
        [[ ! -d "$dir" || -e "$dir/complete" || -e "$dir/rolled-back" ]] ||
            die "The installation ${dir%/} did not finish. Undo it first: $0 --rollback"
    done
}

main() {
    parse_args "$@"
    check_environment
    if [[ -n "$ROLLBACK_DIR" ]]; then run_rollback; return; fi

    [[ "$DRY_RUN" == true ]] || take_lock
    check_interrupted
    stage_ruleset
    apply_site_conf
    stage_lists
    stage_conf
    [[ "$WITH_INTEGRATIONS" == false ]] || stage_integrations
    stage_retired
    check_conflicts
    make_plan > "$STAGE/plan.txt" || die "Cannot write to $STAGE"
    local changes
    changes="$(wc -l < "$STAGE/plan.txt" | tr -d ' ')"

    if [[ "$changes" -gt 0 ]]; then preflight; else
        compile_lists || die "Nothing to change, but the current ruleset does not pass wazuh-analysisd -t"
        log "Everything is up to date"
    fi
    if [[ "$DRY_RUN" == true ]]; then
        sed 's/^/  /' "$STAGE/plan.txt"
        [[ "$WITH_GROUPS" == false ]] || apply_groups
        log "Dry run: $changes files would change"
        return
    fi

    if [[ "$changes" -gt 0 ]]; then
        confirm "Change $changes files$([[ ! -e "$NEW$CONF" ]] || echo ', <ruleset> in ossec.conf included')$([[ "$RESTART" == false ]] || echo ', and restart the manager')? (--dry-run lists them)"
        check_running
        mkdir -p "$STATE" && chmod 0750 "$STATE" || die "Cannot create $STATE"
        check_space
        BACKUP="$STATE/$(date -u '+%Y%m%d-%H%M%S')"     # UTC: the names give the order
        mkdir "$BACKUP" && chmod 0750 "$BACKUP" || die "Cannot create $BACKUP"
        log "Backup: $BACKUP"

        UNDO_ON_SIGNAL=true
        apply_plan || undo "Copying the files failed"
        log "$changes files changed"
        STRICT=true validate || undo "wazuh-analysisd -t rejected the ruleset"
        if [[ "$RESTART" == true ]]; then
            log "Restarting the manager"
            restart_manager || undo "The restart failed"
            health_check || undo "The manager is not healthy"
        else
            warn "Not restarted: the new ruleset is active after the next restart (cluster workers may load it sooner)"
        fi
        backup_paths "$BACKUP" | while IFS= read -r path; do
            [[ "$path" == "$STATE"/* || ! -e "$path" ]] || sha256sum "$path"
        done > "$BACKUP/installed.sha256"
        touch "$BACKUP/complete" || undo "Cannot write to $BACKUP"
        UNDO_ON_SIGNAL=false
    fi
    [[ "$WITH_GROUPS" == false ]] || apply_groups
    [[ -z "$BACKUP" ]] || log "Done. To undo: $0 --rollback $BACKUP"
}

main "$@"
