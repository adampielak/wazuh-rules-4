# Installation

## Requirements

- Wazuh manager 4.x, root shell, bash 4.4 or newer. Tested on 4.14.12.
- Free space for the backup, a few dozen MB. The installer checks it before the first change.
- An `ossec.conf` with the four default lines in `<ruleset>`: `decoder_dir` and `rule_dir` for
  `ruleset/` and for `etc/`. If one is missing or commented out, the installer stops and you merge
  [`config/ossec-ruleset.xml`](../config/ossec-ruleset.xml) by hand.
- A ruleset that passes `wazuh-analysisd -t` before the installation.
- No rules, decoders or scripts of your own with the same rule IDs or file names. The installer lists
  collisions and stops before changing anything. It does not compare decoder names inside files.

## What the installer does

1. Copies the repository files to a temporary directory and replaces placeholders with the values from
   `site.conf`. A key that does not look like one of the placeholders stops the run.
2. Merges lists. Keys missing from a list that exists are added from `lists/content`; your own keys
   stay. Lists from `lists/site` are copied only when you do not have them.
3. Prepares `ossec.conf` with the missing exclusions and `<list>` lines in `<ruleset>`.
4. Checks for collisions with files and rule IDs that are not part of this set.
5. Runs `wazuh-analysisd -t` on a temporary copy of the ruleset, your own rules, decoders and lists,
   and the engine options. Other files from `etc/` are not copied, except `ossec.conf`. A new error, a duplicate rule ID or a rule that lost its parent stops the run. `--dry-run` ends here and
   lists the changes.
6. Asks, backs up every file it is about to change to `/var/ossec/backup/wazuh-rules-4/<time>/`, then
   copies. The time in the directory name is UTC.
7. Tests the installed ruleset, restarts the manager and waits until it is healthy. If this fails, or
   you interrupt the installer, the previous state comes back.

When nothing has changed since the last run, the installer makes no backup and does not restart the
manager.

Rule and decoder files that a newer version of this set no longer has are removed from the manager too,
integration scripts only with `--with-integrations`. Lists and lines in `ossec.conf` stay. A line in
`<ruleset>` that the installer added and you removed is not added again. To get such lines back, delete
`/var/ossec/backup/wazuh-rules-4/ossec-lines.txt` and run the installer. If you put back an `ossec.conf`
from before the installation, the ruleset does not pass `wazuh-analysisd -t` and the installer stops: merge
[`config/ossec-ruleset.xml`](../config/ossec-ruleset.xml) by hand then.

The sample `local_rules.xml` that ships with Wazuh is removed because rule 100001 collides. An edited one
stops the installation until you renumber that rule.

Edit the files in your copy of this repository, not on the manager. The installer warns about a file
that was edited on the manager, puts that version in the backup and replaces it. It compares content
only: a wrong owner or mode of a file is not noticed.

Do not delete `/var/ossec/backup/wazuh-rules-4`. Besides the backups it holds `last/`, the record of the
files that this set installed. Without it the installer takes them for your own and refuses to update
them. Directories named after a time are the backups. Delete them starting with the oldest: with a newer
one missing, a rollback to an older one mixes two versions.

## Options

| Option | Effect |
|---|---|
| `-n`, `--dry-run` | Shows the changes and tests them in a copy in `/tmp`, changes nothing in Wazuh. Works with `--rollback` too |
| `-y`, `--yes` | No question; required without a terminal |
| `--site-conf FILE` | Values for the placeholders, default `site.conf` next to the script, then the one used last time |
| `--with-integrations` | Copies scripts and systemd units, see [INTEGRATIONS.md](INTEGRATIONS.md). Nothing is enabled |
| `--with-agent-groups` | Creates missing agent groups, see [AGENT-GROUPS.md](AGENT-GROUPS.md). Existing groups are not touched. The manager has to run |
| `--no-restart` | Validates, leaves the restart to you |
| `--rollback [DIR]` | Undoes the last installation, or every installation back to the backup in `DIR` |

## Undo

`./install.sh --rollback` restores changed files, removes added ones and restarts the manager. Agent
groups stay, because agents may already be assigned to them; the script prints their names. Timers and
services from this set are disabled before their unit files are removed.

A manager that was not running before the rollback stays stopped, for example after a crash. Check it
with `/var/ossec/bin/wazuh-analysisd -t` and start it with `systemctl start wazuh-manager`.

The rollback goes back to the state before the installation, so list entries, keys in
`integrations.env` and blocks in `ossec.conf` that you added later disappear from the live files.
Their last versions are kept in `undone/files` in the backup directory, and the script lists the files
you changed. `./install.sh --rollback --dry-run` shows what would be restored and removed.

If the server goes down during an installation, the next run asks you to undo the unfinished one first.
When a rollback is interrupted and you repeat it, the files saved by the first attempt are in
`undone-<time>`.

A rollback that cannot replace a file, because it is immutable, mounted separately or the disk is full,
names that file (on a full disk a temporary one, `undone/part`) and puts everything back as it was.
Remove the cause and run it again. If that is not
possible, finish by hand in the backup directory. The second command copies files only, because
the directories in the backup have other permissions than the real ones, and writes into a file that
cannot be replaced, such as an `ossec.conf` that is a mount of its own:

```sh
cd /var/ossec/backup/wazuh-rules-4/<time>
(cd files && find . ! -type d -exec sh -c 'cp -pPT --remove-destination "$1" "/$1" || cat "$1" > "/$1"' _ {} \;)
xargs -r -d '\n' rm -f < added.txt
find /var/ossec/etc/lists -name '*.cdb' -delete      # compiled again by the next command
/var/ossec/bin/wazuh-analysisd -t && touch rolled-back
```

`rolled-back` tells the installer that this installation no longer counts.

## Stock files that are switched off

`config/ossec-ruleset.xml` excludes five stock decoder files (Cisco IOS, FortiGate, Symantec, Zeus,
Dragon NIDS) and the four rule files that depend on them. The set has its own Cisco and FortiGate
decoders. If you collect Symantec, Zeus or Dragon logs, remove those exclusions in pairs: the decoder
file together with its rules.

`config/ossec-ruleset-optional.xml` lists 26 more stock rule files that you may not
need, among them Palo Alto, F5, Sophos and GCP. The installer leaves them on.

## Cluster

Run the installer on the master; on a worker it stops. Rules, decoders, lists and agent groups reach the
workers by cluster synchronisation. These do not, so repeat them on every worker:

- the `<ruleset>` block in `ossec.conf` (exclusions and `<list>` lines),
- scripts in `/var/ossec/integrations` and `<integration>` blocks: each node forwards its own alerts.

The block and the files work only together. A worker that has one without the other does not pass
`wazuh-analysisd -t` and does not start, so do not restart a worker halfway:

1. Merge [`config/ossec-ruleset.xml`](../config/ossec-ruleset.xml) into `ossec.conf` on every worker.
   Do not restart them.
2. Run the installer on the master.
3. Wait until the files are on the workers, for example until `ls /var/ossec/etc/rules | wc -l` gives the
   same number as on the master.
4. On each worker, one after another: `/var/ossec/bin/wazuh-analysisd -t`, then restart it.

To undo, restore `ossec.conf` on the workers, run the rollback on the master, wait for the
synchronisation and restart the workers in the same way.

Workers load synchronised rules on their own, so with `--no-restart` they can use the new ruleset before
the master does. The installer was tested on a single manager, not in a cluster.

## Checking the result

```sh
/var/ossec/bin/wazuh-analysisd -t
echo "Dec 31 10:00:00 host pvedaemon[1]: authentication failure; rhost=::ffff:198.51.100.9 user=root@pam msg=x" \
  | /var/ossec/bin/wazuh-logtest
```

The second command should end with rule 87201.
