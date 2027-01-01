# wazuh-rules-4

Rules, decoders, CDB lists, integrations and agent configuration for Wazuh 4.x, taken from a working
SOC deployment and stripped of everything that identified it. One script installs the set on a manager
and can undo it.

| Directory | What is in it | Where it goes |
|---|---|---|
| [`rules/`](rules) | 217 files, 4391 rules, 21 categories | `/var/ossec/etc/rules/` |
| [`decoders/`](decoders) | 103 files, 19 categories | `/var/ossec/etc/decoders/` |
| [`lists/content/`](lists/content) | CDB lists with ready content (hashes, malicious addresses, audit keys) | `/var/ossec/etc/lists/`, merged with yours |
| [`lists/site/`](lists/site) | CDB lists you fill in, with one or two sample entries | `/var/ossec/etc/lists/`, only when missing |
| [`integrations/`](integrations) | Alert forwarders and data collectors: Entra ID, Defender, MISP, Teams, Shodan and others | `/var/ossec/integrations/`, on request |
| [`active-response/`](active-response) | Address blocking limited to one agent group | Agents, through the `AR` group |
| [`agents/`](agents) | `agent.conf` for 12 groups, scripts and SCA policies | `/var/ossec/etc/shared/<group>/`, on request |
| [`config/`](config) | Blocks for `ossec.conf` | `<ruleset>` by the installer, the rest by hand |

Documentation:

- [Installation](docs/INSTALL.md): what the installer does, options, undo, clusters
- [Customisation](docs/CUSTOMISATION.md): placeholders, lists, what to tune first
- [Integrations](docs/INTEGRATIONS.md): requirements and wiring of every script
- [Agent groups](docs/AGENT-GROUPS.md): what each group collects and what it needs
- [Catalogue](docs/CATALOGUE.md): every rule and decoder file with its IDs and content

## Rulesets

Each name leads to a description further down. Decoders are counted in files.

| Ruleset | Rules | Files | Decoders | Detects |
|---|---:|---:|---:|---|
| [windows](#windows) | 636 | 33 | 2 | Sysmon events mapped to ATT&CK, Active Directory attacks, Defender, RDP, PowerShell, persistence |
| [linux](#linux) | 76 | 12 | 9 | SSH logins, privilege escalation, kernel integrity, eBPF programs, server management controllers |
| [containers](#containers) | 466 | 21 | 16 | Kubernetes API audit, Kyverno, Calico, Falco, Tetragon, etcd, Docker, Trivy |
| [cloud-identity](#cloud-identity) | 244 | 7 | 4 | Entra ID sign-ins, Office 365 audit, Defender for Endpoint, Purview, AD FS, Snowflake, Google Cloud |
| [fortigate](#fortigate) | 264 | 19 | 6 | Traffic, VPN, IPS, antivirus, web filter, DNS, administrators, HA and DoS policies |
| [network-devices](#network-devices) | 223 | 17 | 23 | Cisco, Juniper, Meraki, UniFi, Cumulus, IBM switches, TACACS+ |
| [network-ids](#network-ids) | 52 | 5 | 3 | Suricata, Snort, Arkime, sFlow |
| [web](#web) | 245 | 15 | 7 | HAProxy, WordPress, PHP exploitation, IIS, Traefik, Squid, ModSecurity |
| [mail](#mail) | 2 | 1 | 1 | Dovecot logins |
| [dns](#dns) | 21 | 5 | 5 | DNS tunnelling and exfiltration, PowerDNS Recursor |
| [databases](#databases) | 38 | 4 | 5 | MySQL, MariaDB, MongoDB, Patroni |
| [virtualization](#virtualization) | 173 | 7 | 5 | Guest escape on KVM, VMware ESXi, vCenter and NSX, Proxmox VE |
| [backup](#backup) | 37 | 2 | 2 | Veeam jobs, deleted backups, weakened protection |
| [ai](#ai) | 312 | 13 | 6 | Prompt injection, LLM gateways, self-hosted models, MCP servers, AI-driven attack tools |
| [threat-intel](#threat-intel) | 139 | 10 | 1 | MISP matches, Shodan, Shadowserver, CAPE sandbox, BBOT, named malware |
| [vulnerability](#vulnerability) | 54 | 7 | 3 | Vulnerability Detector, EPSS and CISA KEV, Nessus, Tenable, nmap |
| [compliance](#compliance) | 135 | 4 |  | ISO/IEC 27001:2022 checks for Linux and Windows, one kernel flaw check |
| [active-response](#active-response) | 58 | 9 | 1 | Selects which attackers get blocked, and guards against loops |
| [wazuh](#wazuh) | 52 | 7 | 2 | Silent and new agents, log backup, open ports, command output |
| [tuning](#tuning) | 291 | 17 |  | Suppressions and changed levels for stock and custom rules |
| [general](#general) | 873 | 2 | 2 | Two large mixed collections: malware families, YARA, Vault, SentinelOne, Keycloak and others |

## Quick start

On the manager (in a cluster: on the master), as root:

```sh
git clone <address of this repository> wazuh-rules-4
cd wazuh-rules-4
cp site.conf.example site.conf   # fill in at least the first section
./install.sh --dry-run           # shows every file that would change
./install.sh
```

The repository is private, so `git clone` asks for a token. To avoid putting one on the server, copy
an archive instead:

```sh
git archive --prefix=wazuh-rules-4/ HEAD | ssh root@manager 'tar -x -C /root'
```

The installer needs only bash 4.4 or newer and standard tools, and downloads nothing. It backs up what it
changes, tests the new ruleset in a temporary copy, installs it, restarts the manager and goes back to
the previous state if a step fails. `./install.sh --rollback` undoes the last installation.

## Before you install

- Set the home country in `site.conf`. Until then every Entra ID sign-in counts as foreign and raises
  an alert.
- The set switches off nine stock files in `ossec.conf` and overwrites some stock rules. If you have rules of your
  own, the installer stops when their IDs or file names collide with this set.
- Expect tuning. The rules were tuned for one environment; levels and exclusions reflect its traffic.

## What each ruleset detects

The four-digit numbers are the beginnings of file names. Every rule file with its ID range is in the
[catalogue](docs/CATALOGUE.md). "Needs" lists the log sources, settings and CDB lists the rules depend on.

### windows

- **Sysmon mapped to ATT&CK** (`1550` to `1670`): one file per event type: process creation, network connections, image loads, process access, file and registry changes, named pipes, DNS queries.
- **Suspicious activity in Sysmon** (`2530`, `2620`, `2680` to `2720`): misuse of `regsvr32`, `rundll32`, `bitsadmin` and `certutil`, Office starting a shell, Mimikatz, WMI and driver events, tools of extortion groups, unquoted service paths, registry persistence, remote access tools installed as a service.
- **Active Directory** (`1690`, `1700`): DCSync, Kerberoasting, pass-the-hash, NTLM relay, changes in privileged groups, cleared logs.
- **Windows itself** (`1300`, `1350`, `1900`, `1950`, `2270`, `2420`, `2630`): logon sessions, offensive PowerShell and AMSI bypass, RDP sessions, Defender outbreaks and disabled protection, attack surface reduction, Hyper-V, firewall, scheduled tasks, shadow copies, the RoguePlanet privilege escalation chain.
- **Sensor health** (`1190`, `2540`, `2610`, `2640`): Sysmon missing, stopped or reconfigured.
- **Chainsaw** (`1180`): results of a scheduled Sigma hunt over event logs.

Needs: the `WINDOWS` agent group and Sysmon with your own `sysmonconfig.xml`. The inventory rules in `1690` also need the `ad_integration` source, which is not in this repository.

[Rules](rules/windows) · [Decoders](decoders/windows) · [File list](docs/CATALOGUE.md#windows)

### linux

- **Logins** (`1340`, `2590`): SSH logins and brute force from outside addresses, Vaultwarden logins.
- **Accounts and privileges** (`1850`, `1920`, `2700`): root password, `wheel` and `root` group membership, private SSH keys created or read, SUID files, sudoers, loader paths, cron.
- **Kernel** (`1470`, `1980`): Linux Kernel Runtime Guard alerts, eBPF programs outside an approved baseline.
- **Services and hardware** (`1290`, `1410`, `1450`): LDAP failures in nslcd, log forwarding stopped in rsyslog, IPMI sessions and Redfish events.
- **Others** (`1870`, `1890`): changes in nmap output, the Panchan botnet.

Needs: the `default` agent group for FIM and logs. `1980` reads `/var/log/ebpf-inventory.json`, which needs a collector of your own. `1890` reads the output of `agents/scripts/linux/panchan_detect.sh`, which no group runs.

[Rules](rules/linux) · [Decoders](decoders/linux) · [File list](docs/CATALOGUE.md#linux)

### containers

- **Kubernetes API audit** (`1240`, `2120`, `2130`, `2210`, `2220`, `2260`): access to secrets and tokens, `exec` into pods, RBAC changes, certificate requests, pods that mount the host file system, the same for vcluster.
- **Kyverno** (`1230`, `1510`, `2140`): admission refusals, policy violations, webhook errors, changed policy files and exceptions.
- **Runtime** (`1260`, `2030`, `2230`): Falco over syslog and JSON, Tetragon, shells started by web servers, persistence paths.
- **Network** (`1210`, `1250`, `1520`): Calico CNI, calico-node and Felix errors, dropped packets, endpoints without a policy.
- **Platform health** (`1220`, `1270`, `2200`): pod and K3s logs, etcd leadership and disk speed.
- **Docker and images** (`0561`, `1430`, `1840`): container events, CPU and memory above 80%, unhealthy containers, Trivy results.

Needs: the `K8S` or `DOCKER` agent group, and API server audit logging switched on in the cluster.

[Rules](rules/containers) · [Decoders](decoders/containers) · [File list](docs/CATALOGUE.md#containers)

### cloud-identity

- **Entra ID sign-ins** (`1530`): blocked and risky sign-ins, sign-ins outside the home country, impossible travel.
- **Office 365** (`2360`, `1880`): 160 rules for audit log operations, logins by country.
- **Microsoft security products** (`2370`, `1400`): Defender for Endpoint alerts and indicators, Purview insider risk.
- **AD FS** (`2650`): failed logins, lockouts, configuration and certificate changes.
- **Other clouds** (`2170`): Snowflake, Google Cloud, Imperva WAF, and Rapid SCADA.

Needs: `custom-entrasignins.py` and `defender_for_endpoint_alerts.py` from [`integrations/`](integrations), the Wazuh Office 365 module, and your country in `site.conf`. Lists: `trusted_users`, `entra_ignored_users`.

[Rules](rules/cloud-identity) · [Decoders](decoders/cloud-identity) · [File list](docs/CATALOGUE.md#cloud-identity)

### fortigate

- **Traffic** (`1010`): denied connections, port scans, transfers of 500 MB and more to public addresses, long sessions, outbound connections from watched subnets.
- **VPN** (`1020`): failed SSL-VPN and IPsec logins, password spraying, logins from several countries.
- **Security profiles** (`1030`, `1040`, `1090`, `1100`, `1110`, `1320`, `1330`): IPS, antivirus and sandbox, web filter, DNS filter, application control, WAF.
- **The device** (`1120` to `1150`, `2050`): administrator logins and configuration changes, reboots and firmware, HA failover, DoS policies, port status.
- **Correlation** (`1160`): chains such as a scan followed by an IPS hit.
- **Older formats and collections** (`2040`, `2060`, `2070`).
- **Out-of-band network** (`8070`): raised levels for a FortiGate that guards a management network.

Needs: FortiGate syslog sent to the manager. Lists: `fortigate-admins` (fill it in, other administrators raise an alert), `fortigate-ioc`, `fortigate-services`, `fortigate-malware`.

[Rules](rules/fortigate) · [Decoders](decoders/fortigate) · [File list](docs/CATALOGUE.md#fortigate)

### network-devices

- **Cisco** (`1770`, `1780`, `1830`): IOS and NX-OS logins, brute force, accounts, interfaces; Cisco AMP events.
- **Juniper SRX** (`2100`, `2110`): sessions, alerts, IKE errors.
- **Meraki** (`1860`, `2300`): denied flows, VPN, wireless and appliance events.
- **UniFi** (`1750`, `2560` to `2580`): access points, switches, controller, Dream Machine.
- **Cumulus Linux, IBM Switch OS** (`8110`, `8160`): configuration commands, bonds, routes, logins.
- **TACACS+** (`1930`, `2550`, `8130`): authentication, enable mode, disruptive commands recorded by accounting.
- **Graylog relay** (`8080`): Cisco, HPE, NVIDIA and Cumulus messages forwarded by Graylog.

Needs: syslog from the devices. For tac_plus-ng log files, the `TACACS` agent group.

[Rules](rules/network-devices) · [Decoders](decoders/network-devices) · [File list](docs/CATALOGUE.md#network-devices)

### network-ids

- **Suricata** (`1000`, `2600`): EVE event types, repeated alerts, scans, brute force, addresses with a bad reputation, exclusions for your scanners.
- **Snort and generic IDS** (`2090`): replaces the stock file 0240, which the installer switches off.
- **sFlow** (`2440`): connections to suspicious ports, lateral movement over SMB, RDP and WinRM.
- **Arkime** (`1740`): health of packet capture and of the viewer.

Needs: Suricata `eve.json`; flow records in JSON for the sFlow rules.

[Rules](rules/network-ids) · [Decoders](decoders/network-ids) · [File list](docs/CATALOGUE.md#network-ids)

### web

- **HAProxy** (`0019`, `1480`): HTTP errors, SQL injection, XSS, Shellshock, an attack answered with code 200, WAF denials, rate limiting.
- **WordPress** (`0950`, `1360`): attack tools, webshell paths, PHP files in the uploads directory, changed plugins, users and files.
- **PHP exploitation** (`0300`, `0301`, `0366`, `0900`, `1080`, `2390`): stages of PHP2Shell and of the `upload_progress` flaw, from scans and crashed workers to webshells and commands run by the web server account.
- **IIS** (`8150`): exploitation, processes started by `w3wp.exe`, machine keys.
- **Others** (`1680`, `1940`, `2490`, `8000`): ModSecurity, Nikto and WPScan, tunnels through Squid, file inclusion and SQL injection behind Traefik.

Needs: access logs of the web server or proxy, and the `IIS`, `PHP2SHELL` or `WORDPRESS` agent group. `1360` reads a state monitor that is not in this repository.

[Rules](rules/web) · [Decoders](decoders/web) · [File list](docs/CATALOGUE.md#web)

### mail

Successful and failed Dovecot logins from the network (`2730`). Blocking rules for Postfix, Exim and Dovecot are in [`active-response`](#active-response).

[Rules](rules/mail) · [Decoders](decoders/mail) · [File list](docs/CATALOGUE.md#mail)

### dns

- **Tunnelling** (`1960`, `9030`, `9050`): encoded labels, deep subdomains, unusual record types, repeated long labels; known cloud and CDN zones are suppressed.
- **Exfiltration** (`9060`): volume of DNS data, FortiGate transfers of 1 GB and more.
- **PowerDNS Recursor** (`1460`): queries for domains on the indicator list.

Needs: DNS query logs in the format of the [`dns_monitor` decoder](decoders/dns), your own domain in `site.conf`. List: `malicious-ioc/malicious-domains`.

[Rules](rules/dns) · [Decoders](decoders/dns) · [File list](docs/CATALOGUE.md#dns)

### databases

- **MySQL and MariaDB** (`1390`, `2290`): failed logins, server errors, brute force.
- **MongoDB** (`2240`): failed authentication, dropped databases and collections, new users, changed IP access list in Atlas.
- **PostgreSQL clusters** (`1280`): Patroni failover, vip-manager, lost connection.

Needs: error logs and audit logs of the databases.

[Rules](rules/databases) · [Decoders](decoders/databases) · [File list](docs/CATALOGUE.md#databases)

### virtualization

- **KVM and QEMU** (`1370`): signs of a guest escape: faults in KVM and vhost code, child processes of QEMU, AppArmor denials, changed hypervisor modules and libvirt configuration.
- **VMware** (`2000`, `2010`, `8090` to `8120`): ESXi logins and commands, deleted files, vCenter password guessing and API sessions, privileged commands on the appliance, NSX Edge firewall.
- **Proxmox VE** (`2670`): root logins, destroyed guests, storage changes.

Needs: syslog from ESXi, vCenter and NSX; the agent on KVM and Proxmox hosts.

[Rules](rules/virtualization) · [Decoders](decoders/virtualization) · [File list](docs/CATALOGUE.md#virtualization)

### backup

- **Veeam over syslog** (`1540`): job results, restores, deletions, malware detection.
- **Veeam event channel** (`2660`): deleted backups and repositories, disabled multi-factor or four-eyes approval, changed encryption passwords, new roles.

Needs: Veeam syslog, or the agent on the Veeam server reading the `Veeam Backup` channel.

[Rules](rules/backup) · [Decoders](decoders/backup) · [File list](docs/CATALOGUE.md#backup)

### ai

- **Attacks on language models** (`1310`, `1730`, `2450`): prompt injection, jailbreak phrases, system prompt leaks, secrets in traffic, dangerous MCP tools, rogue MCP servers.
- **Gateways and model servers** (`1070`, `1490`, `1710`, `1720`, `1200`): LiteLLM, Ollama, vLLM, Open WebUI, access denials, errors and limits, NVIDIA GPU monitoring.
- **AI tools in use** (`1790`, `1800`, `2330`, `8170`): Claude Code and Claude Desktop on endpoints, DNS queries for model providers.
- **AI-driven attack tools** (`8060`): 76 rules for markers that autonomous pentest frameworks leave in web logs.

Needs: logs of the gateway or model server. List: `ai_sec_dangerous_tools`. Set `example-model-a` and `example-model-b` in `site.conf`.

[Rules](rules/ai) · [Decoders](decoders/ai) · [File list](docs/CATALOGUE.md#ai)

### threat-intel

- **MISP** (`2160`, `2310`): indicators matched by `custom-misp` and the MISP feed, canary names.
- **Your exposure** (`1060`, `2460`, `2470`): BBOT findings, Shadowserver reports, new ports, certificates and CVEs seen by Shodan.
- **Sandbox** (`1050`): CAPE detonations and task failures.
- **Named threats** (`2410`, `2430`, `8040`, `8050`): REVSTEALER, Salat stealer, the ARTEX attack framework.

Needs: the matching script from [`integrations/`](integrations) for MISP and Shodan, the `BBOT` agent group, Shadowserver reports written by its ECS logger.

[Rules](rules/threat-intel) · [Decoders](decoders/threat-intel) · [File list](docs/CATALOGUE.md#threat-intel)

### vulnerability

- **Wazuh Vulnerability Detector** (`1810`): results by severity; findings without a fix are muted.
- **Priority** (`1990`): vulnerabilities with EPSS, CVSS and CISA KEV data.
- **Scanners** (`1500`, `2320`, `2350`, `2380`): Tenable Security Center, Nessus, nmap, Pentest-Tools.com.
- **Asset mapper** (`1170`): new and missing network devices, changed firmware.

Needs: `vuln-enrichment.py` with its timer for `1990`; results of an external tool for `1170`.

[Rules](rules/vulnerability) · [Decoders](decoders/vulnerability) · [File list](docs/CATALOGUE.md#vulnerability)

### compliance

- **ISO/IEC 27001:2022** (`0596`, `0606`, `0616`): a failed and a passed rule for each control on Linux and Windows, and a score for the whole policy.
- **Copy Fail** (`1820`): hosts exposed to the kernel flaw CVE-2026-31431.

Needs: the SCA policies from [`agents/sca`](agents/sca). The `default` group carries the ISO ones, the Copy Fail policy has to be assigned by hand.

[Rules](rules/compliance) · [File list](docs/CATALOGUE.md#compliance)

### active-response

These rules only add the group that the blocking script listens to. Nothing is blocked until you enable active response.

- **What gets blocked** (`8010` to `8030`, `9000`, `9010`): web injection and probes for secrets seen by HAProxy, attacks on a password reset form, web attacks, abuse of mail servers.
- **Indicators** (`9020`): attackers on the MISP blocklist.
- **Limits** (`9040`, `9070`, `9080`): a longer block for addresses that come back, protection against loops, an IPv6 allowlist.

Needs: the `AR` agent group and the steps in [Agent groups](docs/AGENT-GROUPS.md#active-response). List: `misp-blocklist-ipv4`.

[Rules](rules/active-response) · [Decoders](decoders/active-response) · [File list](docs/CATALOGUE.md#active-response)

### wazuh

- **Agents** (`2280`, `2340`, `2480`): duplicate enrolment, new agents, agents that stopped sending events.
- **Events that stock rules leave without an alert** (`1380`): file system and memory errors, stopped audit service, fail2ban that fails to block, Suricata not capturing.
- **Host state** (`7030`, `8140`): output of monitored commands, new and removed listening ports.
- **Log backup** (`1440`): results of `wazuh-log-backup.sh`.

Needs: `silent-agent-monitor` and `new-agent-detector` from [`integrations/`](integrations). List: `audit-keys`.

[Rules](rules/wazuh) · [Decoders](decoders/wazuh) · [File list](docs/CATALOGUE.md#wazuh)

### tuning

Nothing here detects anything new. The files suppress known noise or change levels: Windows and Sysmon (`1910`, `2020`, `2400`, `2520`), DNS and Kerberos (`2080`), web and mail (`1420`, `2190`, `2500`), Office 365 (`2510`), VMware (`7010`, `7020`), stock rules in general (`2250`, `7000`, `8810`, `8820`), service accounts (`8800`), command output (`7040`).

Read this category first if a rule has another level than you expect. Many exceptions use placeholders from `site.conf` and do nothing until you set them. List: `nessus-exclude`.

[Rules](rules/tuning) · [File list](docs/CATALOGUE.md#tuning)

### general

- **`2150`**: web logs, SSH exceptions, file hashes and addresses on indicator lists, Keycloak, eBPF, impossible travel, USB drives, results of the AI triage script.
- **`2180`**: 710 rules. Behaviour of named malware (Sysjoker, LimeRAT, AsyncRAT, Venom RAT, RapperBot, Koske, Auto-color, several ransomware families), YARA and active response results, HashiCorp Vault, SentinelOne, Bitdefender, Mimecast, Open Policy Agent, Dependency-Track, DefectDojo, MikroTik.

Most rules stay silent unless you run the product they describe. Lists: `trusted-ips`, `allowed_ips`, `csirt_watchlist`, `usb-drives`, `ioc`, `malicious-ioc/*`, `malware-hashes-md5`. Read [Rules to review first](docs/CUSTOMISATION.md#rules-to-review-first) before using this category: some of its rules hide a lot.

[Rules](rules/general) · [Decoders](decoders/general) · [File list](docs/CATALOGUE.md#general)

## Tested versions

The content comes from Wazuh 4.14.11. The installer was tested on a clean 4.14.12 manager (Debian 13):
installation, repeated installation, undo, interruption, a broken rule, conflicts of IDs and file names. The integrations
were not run against live external services with the example values used here.

## Sources

`logonsessions.ps1` and `sigcheck.ps1` follow scripts from auroranetworks.net, `check-sysmon-lite.ps1`
comes from [BlueWolfNinja/wazuh-resources](https://github.com/BlueWolfNinja/wazuh-resources), the
silent and new agent detectors from [wazuh/integrations](https://github.com/wazuh/integrations). The
one-script installation follows the idea of
[socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules). Some rules were adapted from
public sources over the years and the origin of each was not recorded, so the repository has no
licence. Clear that up before sharing it.
