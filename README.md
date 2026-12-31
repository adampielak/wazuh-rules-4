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
