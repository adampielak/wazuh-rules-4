# Agent groups

`./install.sh --with-agent-groups` creates the groups below when they do not exist and copies the files
listed in [`agents/groups/files.map`](../agents/groups/files.map). It assigns no agents and does not
change a group that exists, `default` included. The manager has to run, because the groups are created
through it. If that is interrupted, delete the last group before the next run, because it may be
incomplete: `/var/ossec/bin/agent_groups -r -g NAME -q`. To use the `default` configuration, merge
[`agents/groups/default/agent.conf`](../agents/groups/default/agent.conf) yourself.

```sh
/var/ossec/bin/agent_groups -a -i 001 -g WINDOWS -q
```

| Group | Collects or does | Needs |
|---|---|---|
| `default` | FIM, logs, command output and ISO 27001 SCA policies for Linux and Windows | |
| `WINDOWS` | Windows event channels, installs and updates Sysmon | `sysmonconfig.xml` in the group directory |
| `AD` | Active Directory inventory (`ad_inventory.ps1`) | A domain controller or a host with the AD module |
| `IIS` | IIS logs, FIM of sites and configuration, host audit | Site names in the `EXAMPLE-IIS01` block |
| `DOCKER` | Container events, list, statistics and logs | The Python module `docker` on the agent, for the events |
| `K8S` | Pods, containers, audit log, Falco, Calico | `crictl` |
| `PHP2SHELL` | FIM of `/var/www`, SCA policy for mod_php 8.3 | |
| `WORDPRESS` | FIM of a WordPress site | Your path instead of `/var/www/example.com`. For rules in `1360` also a script that writes `/var/lib/wp-state-monitor/events-example-com.json`; it is not part of this repository |
| `TACACS` | tac_plus-ng logs | |
| `BBOT` | BBOT scan results from `/var/lib/bbot-wazuh/output.json` | |
| `CLAUDE` | FIM of managed Claude Code settings on macOS and Windows | |
| `AR` | Installs the blocking script | See below |

## Commands from shared configuration

Agents ignore commands that come from the manager unless you allow them locally. In
`/var/ossec/etc/local_internal_options.conf` (Windows: `local_internal_options.conf` in the agent
directory):

```
logcollector.remote_commands=1
wazuh_command.remote_commands=1
sca.remote_commands=1
```

This lets anyone who controls the manager run commands on the agent. Set it only where a group with
commands is used.

## Sysmon

`sysmon-ensure.ps1` downloads Sysmon from download.sysinternals.com, checks the Microsoft signature and
installs or updates it with `sysmonconfig.xml` from the group directory. The configuration file is not
part of this repository; without it, leave the command out. `sysmon-ensure-rollback.ps1` undoes it.

## Active response

`ar-gate` calls the stock `firewall-drop`, but only on agents in the `AR` group. Order of setup:

1. Create the `AR` group and assign the internet-facing Linux hosts to it. `ar-bootstrap.sh` installs
   `ar-gate` and `ar-gate-repeat` on them.
2. Allow remote commands on those agents (previous section).
3. Put your own addresses into `<white_list>` in `ossec.conf`.
4. Paste [`config/ossec-active-response.xml`](../config/ossec-active-response.xml) into `ossec.conf` and
   restart. An address is blocked for 10 minutes, one that comes back for 24 hours.

Keep an enabled `<active-response>` block last in `ossec.conf`. A disabled one at the end switches active
response off for the whole manager.

`active-response/rogueplanet-response.ps1` is a separate Windows script for the rules in `2420`. It is
not installed by any group.

## Files that no group uses

| File | Purpose |
|---|---|
| `agents/scripts/linux/panchan_detect.sh` | Looks for the Panchan botnet |
| `agents/scripts/windows/logonsessions.ps1`, `sigcheck.ps1` | Logon sessions and unsigned files, for rules in `1300` and `1700` |
| `agents/sca/copy-fail-cve-2026-31431-policy.yml`, `php2shell_mitigations.yml` | SCA policies for single checks |
