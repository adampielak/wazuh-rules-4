# Customisation

## Placeholders

Addresses, names and accounts that depend on the environment are reserved or obviously invented
values: networks from RFC 5737 and `2001:db8::/32`, `example.com`, `EXAMPLE-…` and `example-…`
hosts, `svc-…` accounts, country `XX`. Put your own values in `site.conf`. Files in the
repository stay unchanged, so updating the set does not touch your settings.

```sh
cp site.conf.example site.conf
```

Each line is `PLACEHOLDER=value`, and [`site.conf.example`](../site.conf.example) names the rules that
use it. Most entries are exceptions: an address, a host or an account that should not raise an alert.
Leaving one unset means the exception does nothing. Three are worth setting on the first day:

| Entry | Rules | If it stays unset |
|---|---|---|
| `(?!XX$)` | 121008, 121011 | Every Entra ID sign-in is foreign |
| `EXAMPLE-DC0[1-9]` | 201020, 201026 | Replication between your domain controllers is reported as DCSync |
| `example\.com\|spf` | 201200 | Long queries for your own domain count as DNS tunnelling |

Run `./install.sh` again after editing `site.conf`. The installer keeps a copy of the file on the manager
and uses it when a later version of this repository has no `site.conf` next to the script.
`--site-conf /dev/null` goes back to the placeholders.

## Lists

Lists are `key:value` lines. After editing a file in `/var/ossec/etc/lists`, reload the ruleset or
restart the manager.

**CIDR notation does not work in list keys.** A key `10.0.0.0/8` never matches. Write the prefix with a
trailing dot: `10.:allow` for a /8, `192.168.:` for a /16, `192.0.2.:` for a /24.

The installer never removes or changes an entry in a list that exists. A key that you deleted from a
list does not come back with the next installation.

To fill in (`lists/site`):

| List | Used by | Content |
|---|---|---|
| `allowed_ips` | 170190 | Sources whose web attack alerts are dropped. Keep it short: adding `10.` here hides attacks from inside your network |
| `csirt_watchlist` | 170032, 170041 | Addresses from your CSIRT or partners. No effect yet, see below |
| `trusted-ips` | 170030, 170035, `custom-entrasignins.py` | Office and VPN exits. Hides almost every alert of level 6 and higher from them, see below |
| `trusted_users`, `entra_ignored_users` | Entra ID | Accounts expected abroad, accounts to skip |
| `fortigate-admins` | FortiGate | Known administrators; others raise an alert |
| `nessus-exclude` | Vulnerability scanning | Your scanners |
| `usb-drives` | Windows | Serial numbers of approved USB drives |
| `critical_servers` | `custom_shodan.py` | `address or name:Service\|Unit\|Environment\|Criticality\|Owner\|Role` |
| `misp-blocklist-ipv4` | Active response and web rules, 121037 | Written by `misp-blocklist-to-cdb.sh` |

With content (`lists/content`):

| List | Content |
|---|---|
| `malicious-ioc/*`, `malware-hashes-md5` | A snapshot of indicators. It ages; replace it with your own feed |
| `ioc` | Hashes of the EICAR test file, as a format example for your own file indicators |
| `audit-keys` | auditd keys and their meaning |
| `fortigate-ioc`, `fortigate-services`, `fortigate-malware` | Countries, ports and malware names used by FortiGate rules |
| `ai_sec_dangerous_tools` | MCP and LLM tool names that execute commands or change data |
| `ai_sec_jailbreak_patterns`, `ai_sec_secret_patterns`, `amazon/aws-eventnames` | Declared, but no rule reads them now. `ai_sec_secret_patterns` holds model and image registries despite its name |

## Rules to review first

- **170042** (level 0) hides authentication and account messages without an external address when they
  contain a common word such as `user`, `root` or `sh`. It also covers 119902, so creating an account
  with GID 0 raises no alert. Narrow the `<match>` if you rely on Linux account monitoring, and do it in your copy
  of this repository: the next installation replaces files edited on the manager.
- **170030** (level 0) drops almost every alert of level 6 and higher whose source address is in
  `trusted-ips`, not only SSH ones: SQL injection and failed Proxmox logins too. **170035** does the
  same for Shellshock requests. If you want the list only for Entra ID sign-ins, remove both rules.
- **170190** (level 0) drops web attack alerts for addresses in `allowed_ips`.
- **170032** and **170041** read `csirt_watchlist`, but also need the field `ai_triage.full_log` together
  with `srcip`, and nothing in this set writes both. Without that `<field>` line they alert, but only on JSON
  events with `srcip`; SSH, Proxmox and web server logs need a rule of your own.
- **122100** is called "Successful login in an outside country", but it matches the country you put in
  place of `^Example Country$`, not the others.
- **821768** (level 9) fires for every model name without `litellm` until you set `example-model-a` and
  `example-model-b`.
- `rules/tuning/` overwrites stock and custom rules. Read it before asking why a rule has another level.
- `rules/active-response/` only adds groups. Nothing is blocked until you enable active response, see
  [AGENT-GROUPS.md](AGENT-GROUPS.md).

## Adding your own rules

Keep them in separate files with IDs that do not occur in [CATALOGUE.md](CATALOGUE.md). Wazuh loads
files by name, and a file using `if_sid` or `overwrite` on a rule must come after the file that defines
it, so a name starting with `95` or higher is safe.

## Rules without a source here

Some files expect logs from tools that are not in this repository. They do nothing until you send such
logs.

| File | Expects |
|---|---|
| `1170` | Results of an external vulnerability mapping tool |
| `1690` | Integration `ad_integration` with an Active Directory inventory |
| `1880` | The Wazuh Office 365 module |
| `2180` | Alerts from Shuffle, YETI and CriminalIP |
| `2220` | KubeLinter and Kyverno |
| `2460` | Shadowserver reports written by the ECS logger from [The-Shadowserver-Foundation/report_manager](https://github.com/The-Shadowserver-Foundation/report_manager) |
| `1890`, parts of `2180` | Command output with aliases that no group in `agents/` defines, for example `Finding Panchan binary path` |
| `1980` | `/var/log/ebpf-inventory.json` |
| `1370` | Hyper-V command output with the alias `hv-qemu-children` |

## What was left out

Ticketing and messaging scripts tied to one organisation, feed downloaders, one-off installers, agent
groups with a single purpose, and SCA policies that no group used. No rule in
this set depends on them.
