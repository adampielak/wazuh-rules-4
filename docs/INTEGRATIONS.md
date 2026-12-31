# Integrations

`./install.sh --with-integrations` copies the files and enables nothing:

| Files | Destination |
|---|---|
| Scripts and wrappers | `/var/ossec/integrations/`, `root:wazuh` 0750 |
| `*.service`, `*.timer` | `/etc/systemd/system/` |
| `rotate-entra-log.sh`, `wazuh-log-backup.sh` | `/usr/local/bin/` |
| `misp-blocklist-to-cdb.sh` | `/usr/local/sbin/` |
| `*.env.example` | `/var/ossec/etc/*.env`, 0640, only when missing |
| `protected-prefixes.txt.example` | `/var/ossec/integrations/protected-prefixes.txt`, only when missing |

A script of your own with the same name stops the installation. To update the scripts with a newer
version of this set, use the option again: without it they stay as they are.

Then, for each integration you want:

1. Fill in its values in `/var/ossec/etc/integrations.env` or in the separate file named below. Do not
   put secrets in `ossec.conf` when the script can read them from there.
2. Paste its block from [`config/`](../config) into `<ossec_config>` and restart the manager, or enable
   its timer: `systemctl enable --now misp-cdb-sync.timer`.
3. For collectors that write a file, also paste the matching entry from
   [`config/ossec-localfiles.xml`](../config/ossec-localfiles.xml).

In a cluster, `<integration>` blocks and their scripts belong on every node. Collectors run on one node,
otherwise each event arrives several times.

## Alert forwarders

Started by `wazuh-integratord` for each alert that matches the block in
[`config/ossec-integrations.xml`](../config/ossec-integrations.xml).

| Integration | Does | Needs |
|---|---|---|
| `custom-teams` | Posts a card to Microsoft Teams | A Workflows webhook. Only `logic.azure.com` and `api.powerplatform.com` addresses are accepted |
| `custom-alertmanager` | Sends the alert to Prometheus Alertmanager | Address in `hook_url` |
| `custom-misp` | Looks up indicators from the alert in MISP and adds an event with the match | `hook_url`, `MISP_KEY` or the key in `/var/ossec/integrations/misp.key`, `protected-prefixes.txt` |
| `custom-ai-triage` | Asks a language model for a short assessment of the alert | Any endpoint compatible with the OpenAI API, `api_key`, `AI_TRIAGE_MODEL` |
| `custom-impossible_traveler` | Compares the locations of consecutive sign-ins | `geopy` in Wazuh's Python, see below |

Two of them send data outside. `custom-ai-triage` sends alert content to the configured endpoint, so use
one that is allowed to see it. `custom-impossible_traveler` asks ip-api.com about sign-in addresses over
plain HTTP.

`geopy` is not in Wazuh's Python by default:

```sh
/var/ossec/framework/python/bin/python3 -m pip install geopy
```

Repeat this after a manager upgrade, which replaces that Python.

An `<integration>` limited by `<rule_id>` may stay silent for rules reached through `if_sid`
(wazuh/wazuh#35834). Use `<level>` or `<group>` if that happens.

## Collectors

Started by a `command` wodle from [`config/ossec-wodles.xml`](../config/ossec-wodles.xml) or by a systemd
timer. They run with the system Python unless noted.

| Script | Collects | Runs from | Needs |
|---|---|---|---|
| `custom-entrasignins.py` | Entra ID sign-ins, interactive and not | Wodle, 10 min | `msal`, `requests`, `python-dateutil`; `ENTRA_*` |
| `defender_for_endpoint_alerts.py` | Defender for Endpoint alerts and indicators | Wodle, 60 min | `ENTRA_*` |
| `defender_for_endpoint_non_alert.py` | Device list | Wodle, daily | `certifi`; `ENTRA_*` |
| `custom_shodan.py` | Open ports and vulnerabilities of hosts in the `critical_servers` list | Wodle, 60 min; timer for the freshness check | Python 3.11, `requests`; `SHODAN_API_KEY` |
| `monitorIndexing.py` | Alert count in the indexer over 15 minutes | Wodle, 15 min | `requests`; `INDEXER_*` |
| `silent-agent-monitor` | Agents that stopped sending logs | Wodle, 1 h | `/var/ossec/etc/silent-agent-monitor.env` |
| `new-agent-detector` | Newly registered agents | Wodle, 10 min | `/var/ossec/etc/new-agent-detector.env` |
| `vuln-enrichment.py` | EPSS and CISA KEV data for detected vulnerabilities; writes to its own indices | Timer, every 6 h | `requests`; `INDEXER_*` with write access to `epss-vuln-*` |
| `misp-blocklist-to-cdb.sh` | Builds the `misp-blocklist-ipv4` list and reloads the ruleset | Timer, daily | `curl`, `jq`, `python3`; `MISP_BLOCKLIST_URL`, `WAZUH_*` |
| `misp-zmq-to-wazuh.py` | MISP events published over ZeroMQ | Service | `pyzmq`; `MISP_ZMQ_*` |

On Debian and Ubuntu the packages are `python3-msal`, `python3-requests`, `python3-dateutil`,
`python3-certifi` and `python3-zmq`.

`misp-blocklist-to-cdb.sh` refuses an export with fewer than 50 or more than 20,000 entries, and one
that lost over half of the previous entries. The export must carry a `# Entries: N` line or have a
`.sha256` file next to it.

### Microsoft application permissions

Register one application in Entra ID with a client secret and grant these application permissions with
administrator consent:

| API | Permission | Script |
|---|---|---|
| Microsoft Graph | `AuditLog.Read.All` | `custom-entrasignins.py` |
| WindowsDefenderATP | `Alert.Read.All` or `Alert.ReadWrite.All` | `defender_for_endpoint_alerts.py` |
| WindowsDefenderATP | `Ti.ReadWrite` | `defender_for_endpoint_alerts.py`, indicators |
| WindowsDefenderATP | `Machine.Read.All` | `defender_for_endpoint_non_alert.py` |

Sign-in logs through Graph need an Entra ID P1 or P2 licence.

Check the sign-in script before enabling the wodle:

```sh
cd /var/ossec/integrations
./run-with-env python3 custom-entrasignins.py --selftest
./run-with-env python3 custom-entrasignins.py --dry-run --since-hours 1
```

`rotate-entra-log.timer` copies the sign-in log to `/var/ossec/logs/EntraSignIn` every day and empties
the original. If the copy fails, the original stays. Delete old copies yourself.

## Log backup

`wazuh-log-backup.sh` moves closed archive and alert files to a mounted share. It verifies each copy and
**deletes the local original** afterwards. Set `WLB_TARGET` in `integrations.env` to a directory on the
share; the script stops when nothing is mounted there. Then enable `wazuh-backup.timer`. It needs `rsync`, `gzip` and `fuser` (package `psmisc`).
