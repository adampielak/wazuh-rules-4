# Rule and decoder files

The directories are only for reading. The installer copies every file flat into `/var/ossec/etc/rules`
and `/var/ossec/etc/decoders`, because Wazuh loads files in the order of their names. Do not renumber
a file without checking which other files refer to its rules (`if_sid`, `overwrite`).

The ID column shows the lowest and the highest rule ID in the file, not a reserved range. Files with
low numbers in it overwrite stock rules.

## Rules

### active-response

Rules that trigger or guard address blocking.

| File | IDs | Rules | Content |
|---|---|---|---|
| [8010-panel_reset_password_ar_rules.xml](../rules/active-response/8010-panel_reset_password_ar_rules.xml) | 614001–614002 | 2 | Attacks on a password reset form |
| [8020-haproxy_web_injection_ar_rules.xml](../rules/active-response/8020-haproxy_web_injection_ar_rules.xml) | 614101–614194 | 15 | Web injection seen by HAProxy |
| [8030-haproxy_secret_scan_ar_rules.xml](../rules/active-response/8030-haproxy_secret_scan_ar_rules.xml) | 614200–614205 | 6 | Probes for secrets and backup files |
| [9000-ar_block_web_overlays_rules.xml](../rules/active-response/9000-ar_block_web_overlays_rules.xml) | 31106–605002 | 15 | Adds the blocking group to web attack rules |
| [9010-ar_block_mail_overlays_rules.xml](../rules/active-response/9010-ar_block_mail_overlays_rules.xml) | 129914–129925 | 12 | The same for Postfix, Exim and Dovecot |
| [9020-ar_ioc_block_rules.xml](../rules/active-response/9020-ar_ioc_block_rules.xml) | 129910–129927 | 5 | Blocks attackers found on the MISP list |
| [9040-ar_escalation_rules.xml](../rules/active-response/9040-ar_escalation_rules.xml) | 129900 | 1 | Longer block for an address that comes back |
| [9070-ar_loop_guard_rules.xml](../rules/active-response/9070-ar_loop_guard_rules.xml) | 129926 | 1 | Stops active response logs from triggering active response |
| [9080-ar_allowlist_ipv6_rules.xml](../rules/active-response/9080-ar_allowlist_ipv6_rules.xml) | 620001 | 1 | IPv6 allowlist for active response |

### ai

LLM gateways, prompt attacks, AI tools on endpoints.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1070-ai_secure_access_fabric_rules.xml](../rules/ai/1070-ai_secure_access_fabric_rules.xml) | 100850–100866 | 13 | Audit events of an LLM and MCP access gateway: denials, authentication failures |
| [1200-nvidia_dcgm_rules.xml](../rules/ai/1200-nvidia_dcgm_rules.xml) | 232000–232030 | 10 | NVIDIA DCGM: GPU power violations, collection failures |
| [1310-ai_prompt_attacks_rules.xml](../rules/ai/1310-ai_prompt_attacks_rules.xml) | 590000–590012 | 4 | Prompt injection, system prompt leaks and jailbreak phrases |
| [1490-ai_litellm_rules.xml](../rules/ai/1490-ai_litellm_rules.xml) | 821780–821799 | 20 | LiteLLM proxy: errors, limits, access log |
| [1710-ai_inference_gateway_rules.xml](../rules/ai/1710-ai_inference_gateway_rules.xml) | 821750–821770 | 20 | Requests to self-hosted models behind a Kubernetes gateway |
| [1720-ai_infrastructure_rules.xml](../rules/ai/1720-ai_infrastructure_rules.xml) | 821500–821704 | 42 | Ollama, LiteLLM, Open WebUI and AI gateway events |
| [1730-ai_security_rules.xml](../rules/ai/1730-ai_security_rules.xml) | 821000–821206 | 77 | Prompt injection, secrets in LLM traffic, dangerous MCP tools, unknown model registries |
| [1790-claude_code_audit_rules.xml](../rules/ai/1790-claude_code_audit_rules.xml) | 205003–205008 | 6 | Claude Code audit events: rejected tools, permission mode, managed settings |
| [1800-claude_code_otel_rules.xml](../rules/ai/1800-claude_code_otel_rules.xml) | 205000–205002 | 3 | Claude Code OpenTelemetry events |
| [2330-shadow_ai_network_rules.xml](../rules/ai/2330-shadow_ai_network_rules.xml) | 200300–200330 | 5 | DNS queries for LLM providers and DNS over HTTPS |
| [2450-shadow_ai_mcp_rules.xml](../rules/ai/2450-shadow_ai_mcp_rules.xml) | 123200–123240 | 17 | Rogue MCP servers and indirect prompt injection chains |
| [8060-agentic_ai_web_rules.xml](../rules/ai/8060-agentic_ai_web_rules.xml) | 621000–621085 | 76 | Scan markers of AI-driven attack tools |
| [8170-claude_desktop_rules.xml](../rules/ai/8170-claude_desktop_rules.xml) | 636000–636018 | 19 | Files and processes of Claude Desktop on endpoints |

### backup

Veeam.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1540-veeam_backup_rules.xml](../rules/backup/1540-veeam_backup_rules.xml) | 300025–300060 | 24 | Veeam syslog: job results, deletions, malware detection |
| [2660-veeam_channel_rules.xml](../rules/backup/2660-veeam_channel_rules.xml) | 639100–639112 | 13 | Veeam Windows event channel: deletions, MFA off, malware |

### cloud-identity

Microsoft 365, Entra ID, AD FS, other clouds.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1400-ms_purview_irm_rules.xml](../rules/cloud-identity/1400-ms_purview_irm_rules.xml) | 615001–615002 | 2 | Microsoft Purview insider risk alerts |
| [1530-entra_id_signins_rules.xml](../rules/cloud-identity/1530-entra_id_signins_rules.xml) | 121001–121050 | 25 | Entra ID sign-ins: blocked, risky, outside the home country, impossible travel |
| [1880-office365_extended_rules.xml](../rules/cloud-identity/1880-office365_extended_rules.xml) | 122100 | 1 | Office 365 logins by country |
| [2170-cloud_services_rules.xml](../rules/cloud-identity/2170-cloud_services_rules.xml) | 240000–240035 | 35 | Snowflake, Google Cloud, Imperva WAF, Rapid SCADA |
| [2360-office365_audit_rules.xml](../rules/cloud-identity/2360-office365_audit_rules.xml) | 108000–108159 | 160 | Office 365 audit log operations |
| [2370-office365_defender_rules.xml](../rules/cloud-identity/2370-office365_defender_rules.xml) | 109000–109016 | 13 | Defender for Endpoint alerts, indicators and recommendations |
| [2650-adfs_federation_rules.xml](../rules/cloud-identity/2650-adfs_federation_rules.xml) | 639000–639010 | 8 | AD FS failures, lockouts, configuration, certificates |

### compliance

SCA results.

| File | IDs | Rules | Content |
|---|---|---|---|
| [0596-iso27001_sca_linux_rules.xml](../rules/compliance/0596-iso27001_sca_linux_rules.xml) | 122200–122265 | 66 | ISO/IEC 27001:2022 SCA results for Linux, one failed and one passed rule per control |
| [0606-iso27001_sca_windows_rules.xml](../rules/compliance/0606-iso27001_sca_windows_rules.xml) | 122266–122327 | 62 | The same for Windows |
| [0616-iso27001_sca_summary_rules.xml](../rules/compliance/0616-iso27001_sca_summary_rules.xml) | 122900 | 1 | Policy score summary for both ISO 27001 policies |
| [1820-linux_copy_fail_sca_rules.xml](../rules/compliance/1820-linux_copy_fail_sca_rules.xml) | 133310–133319 | 6 | SCA results for the Copy Fail kernel flaw (CVE-2026-31431) |

### containers

Docker, Kubernetes and its add-ons.

| File | IDs | Rules | Content |
|---|---|---|---|
| [0561-docker_integration_rules.xml](../rules/containers/0561-docker_integration_rules.xml) | 87901–87958 | 28 | Docker events from the Wazuh Docker wodle, with container names in the descriptions |
| [1210-kubernetes_calico_rules.xml](../rules/containers/1210-kubernetes_calico_rules.xml) | 232100–232130 | 7 | Calico CNI log events and network configuration errors |
| [1220-kubernetes_pods_rules.xml](../rules/containers/1220-kubernetes_pods_rules.xml) | 232200–232250 | 14 | Container logs from pods, by level and operator |
| [1230-kubernetes_kyverno_admission_rules.xml](../rules/containers/1230-kubernetes_kyverno_admission_rules.xml) | 232300–232329 | 16 | Kyverno admission decisions and webhook errors |
| [1240-kubernetes_security_rules.xml](../rules/containers/1240-kubernetes_security_rules.xml) | 232400–232422 | 14 | Kubernetes API audit: secrets, tokens, exec, RBAC changes |
| [1250-kubernetes_calico_extended_rules.xml](../rules/containers/1250-kubernetes_calico_extended_rules.xml) | 232500–232527 | 15 | calico-node and tigera-apiserver errors, network policy failures |
| [1260-falco_syslog_rules.xml](../rules/containers/1260-falco_syslog_rules.xml) | 232600–232615 | 15 | Falco events delivered over syslog |
| [1270-etcd_cluster_rules.xml](../rules/containers/1270-etcd_cluster_rules.xml) | 232620–232633 | 13 | etcd leadership, slow reads, database space |
| [1430-trivy_image_scan_rules.xml](../rules/containers/1430-trivy_image_scan_rules.xml) | 619000–619004 | 5 | Trivy image scan status and vulnerability counts |
| [1510-kyverno_controller_rules.xml](../rules/containers/1510-kyverno_controller_rules.xml) | 999200–999217 | 18 | Kyverno controllers: violations, exceptions, scan errors |
| [1520-calico_felix_rules.xml](../rules/containers/1520-calico_felix_rules.xml) | 999220–999239 | 20 | Calico Felix: dropped packets, endpoints without a policy |
| [1840-docker_containers_rules.xml](../rules/containers/1840-docker_containers_rules.xml) | 100325–128107 | 8 | Container CPU, memory and health from docker stats and docker ps |
| [2030-falco_json_rules.xml](../rules/containers/2030-falco_json_rules.xml) | 75000–630000 | 11 | Falco JSON events by priority, shells from web servers |
| [2120-kubernetes_stratus_rules.xml](../rules/containers/2120-kubernetes_stratus_rules.xml) | 118001–118007 | 5 | Privilege escalation steps simulated by Stratus Red Team |
| [2130-kubernetes_audit_rules.xml](../rules/containers/2130-kubernetes_audit_rules.xml) | 93000–920203 | 118 | Kubernetes audit rules by verb and resource |
| [2140-kyverno_policy_rules.xml](../rules/containers/2140-kyverno_policy_rules.xml) | 101900–101915 | 16 | Kyverno policy files and exceptions changed |
| [2200-kubernetes_k3s_container_rules.xml](../rules/containers/2200-kubernetes_k3s_container_rules.xml) | 232750–232761 | 7 | K3s container errors |
| [2210-kubernetes_audit_json_rules.xml](../rules/containers/2210-kubernetes_audit_json_rules.xml) | 118002–232723 | 21 | API server audit JSON: errors, secrets, certificates |
| [2220-kubernetes_workloads_rules.xml](../rules/containers/2220-kubernetes_workloads_rules.xml) | 230000–230504 | 61 | Workload audit, Falco, KubeLinter and Kyverno findings |
| [2230-linux_tetragon_health_rules.xml](../rules/containers/2230-linux_tetragon_health_rules.xml) | 212000–212042 | 43 | Tetragon events, persistence paths, crontab changes |
| [2260-kubernetes_vcluster_audit_rules.xml](../rules/containers/2260-kubernetes_vcluster_audit_rules.xml) | 232730–232742 | 11 | vcluster API server audit |

### databases

MySQL, MariaDB, MongoDB, PostgreSQL clusters.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1280-patroni_vip_manager_rules.xml](../rules/databases/1280-patroni_vip_manager_rules.xml) | 232640–232655 | 15 | Patroni and vip-manager: failover, lost PostgreSQL connection |
| [1390-mysql8_errorlog_rules.xml](../rules/databases/1390-mysql8_errorlog_rules.xml) | 613000–613004 | 5 | MySQL 8 error log: failed logins, server errors |
| [2240-mongodb_audit_rules.xml](../rules/databases/2240-mongodb_audit_rules.xml) | 250000–250019 | 17 | MongoDB Atlas accounts and data changes |
| [2290-mariadb_audit_rules.xml](../rules/databases/2290-mariadb_audit_rules.xml) | 100705 | 1 | MariaDB brute force |

### dns

Tunnelling, exfiltration, recursor.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1460-pdns_recursor_rules.xml](../rules/dns/1460-pdns_recursor_rules.xml) | 637000–637010 | 3 | PowerDNS Recursor: queries for domains on the IOC list |
| [1960-dns_tunneling_monitor_rules.xml](../rules/dns/1960-dns_tunneling_monitor_rules.xml) | 201200–201207 | 8 | DNS tunnelling signs: encoded labels, depth, query types |
| [9030-dns_monitor_fix_rules.xml](../rules/dns/9030-dns_monitor_fix_rules.xml) | 299062–299065 | 2 | Corrects two DNS monitor rules |
| [9050-dns_tunneling_late_rules.xml](../rules/dns/9050-dns_tunneling_late_rules.xml) | 299070–299073 | 4 | Repeated long encoded DNS labels |
| [9060-dns_exfiltration_rules.xml](../rules/dns/9060-dns_exfiltration_rules.xml) | 611060–611063 | 4 | DNS exfiltration volume, FortiGate transfers of 1 GB and more |

### fortigate

FortiGate.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1010-fortigate_firewall_rules.xml](../rules/fortigate/1010-fortigate_firewall_rules.xml) | 103500–103516 | 17 | Denied traffic, port scans, large transfers, outbound connections from watched subnets |
| [1020-fortigate_vpn_rules.xml](../rules/fortigate/1020-fortigate_vpn_rules.xml) | 101600–101611 | 12 | SSL-VPN and IPsec: failed logins, password spraying, logins from several countries |
| [1030-fortigate_ips_rules.xml](../rules/fortigate/1030-fortigate_ips_rules.xml) | 180700–180712 | 13 | IPS signatures by severity and action, exploitation of listed services |
| [1040-fortigate_antivirus_rules.xml](../rules/fortigate/1040-fortigate_antivirus_rules.xml) | 120800–120805 | 6 | Malware and sandbox verdicts, ransomware names, outbreaks |
| [1090-fortigate_webfilter_rules.xml](../rules/fortigate/1090-fortigate_webfilter_rules.xml) | 100900–100904 | 5 | Web filter categories, phishing and proxy avoidance |
| [1100-fortigate_dns_rules.xml](../rules/fortigate/1100-fortigate_dns_rules.xml) | 101000–101004 | 5 | DNS filter: risky TLDs, generated names, unusual query types and volume |
| [1110-fortigate_application_rules.xml](../rules/fortigate/1110-fortigate_application_rules.xml) | 141100–141103 | 4 | Application control: remote access tools, cloud storage |
| [1120-fortigate_admin_rules.xml](../rules/fortigate/1120-fortigate_admin_rules.xml) | 101200–101212 | 13 | Administrator logins, unknown administrators, configuration changes |
| [1130-fortigate_system_rules.xml](../rules/fortigate/1130-fortigate_system_rules.xml) | 101301–101305 | 5 | Reboot, firmware, licence, resource use, factory reset |
| [1140-fortigate_ha_rules.xml](../rules/fortigate/1140-fortigate_ha_rules.xml) | 101400–101404 | 5 | HA failover, heartbeat loss, unstable cluster |
| [1150-fortigate_dos_rules.xml](../rules/fortigate/1150-fortigate_dos_rules.xml) | 101500–101505 | 6 | DoS policy anomalies, blocked and not blocked |
| [1160-fortigate_correlation_rules.xml](../rules/fortigate/1160-fortigate_correlation_rules.xml) | 109901–109907 | 7 | Chains across FortiGate logs, such as a scan followed by an IPS hit |
| [1320-fortigate_waf_rules.xml](../rules/fortigate/1320-fortigate_waf_rules.xml) | 600000–600030 | 5 | FortiGate WAF signatures |
| [1330-fortigate_webfilter_extra_rules.xml](../rules/fortigate/1330-fortigate_webfilter_extra_rules.xml) | 600100–600102 | 3 | SQL injection, XSS and path traversal in filtered URLs |
| [2040-fortigate_legacy_syslog_rules.xml](../rules/fortigate/2040-fortigate_legacy_syslog_rules.xml) | 500103–500146 | 40 | Older FortiGate rules on the v7 syslog format |
| [2050-fortigate_appliance_rules.xml](../rules/fortigate/2050-fortigate_appliance_rules.xml) | 100000–100021 | 14 | FortiGate port and link status |
| [2060-fortigate_allinone_rules.xml](../rules/fortigate/2060-fortigate_allinone_rules.xml) | 811605–811650 | 36 | FortiGate rules for DNS, SSH inspection and local traffic |
| [2070-fortigate_v7_rules.xml](../rules/fortigate/2070-fortigate_v7_rules.xml) | 100300–100353 | 17 | FortiOS 7 VPN, login and malicious address events |
| [8070-fortigate_oob_escalation_rules.xml](../rules/fortigate/8070-fortigate_oob_escalation_rules.xml) | 622001–622064 | 51 | Raised levels for a FortiGate that guards an out-of-band network |

### general

Two older collections that cover many sources.

| File | IDs | Rules | Content |
|---|---|---|---|
| [2150-soc_general_rules.xml](../rules/general/2150-soc_general_rules.xml) | 221–500416 | 163 | Mixed rules: nmap, Office 365 Defender, web, MISP, SSH exceptions |
| [2180-cross_platform_rules.xml](../rules/general/2180-cross_platform_rules.xml) | 30309–900147 | 710 | Large mixed collection for Windows, Linux, macOS, databases and malware |

### linux

Linux hosts.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1290-linux_nslcd_rsyslogd_rules.xml](../rules/linux/1290-linux_nslcd_rsyslogd_rules.xml) | 232660–232675 | 11 | nslcd LDAP failures, rsyslog forwarding stopped |
| [1340-linux_sshd_auth_rules.xml](../rules/linux/1340-linux_sshd_auth_rules.xml) | 603010–603015 | 6 | SSH logins and brute force from outside addresses |
| [1410-bmc_ipmi_redfish_rules.xml](../rules/linux/1410-bmc_ipmi_redfish_rules.xml) | 616000–616020 | 11 | Server BMC: IPMI sessions, Redfish events |
| [1450-linux_rsyslogd_hup_rules.xml](../rules/linux/1450-linux_rsyslogd_hup_rules.xml) | 634001 | 1 | rsyslog reload, not a restart |
| [1470-linux_lkrg_rules.xml](../rules/linux/1470-linux_lkrg_rules.xml) | 638000–638015 | 16 | Linux Kernel Runtime Guard alerts |
| [1850-linux_syslog_rules.xml](../rules/linux/1850-linux_syslog_rules.xml) | 5901–119903 | 4 | Root password and wheel or root group changes |
| [1870-linux_nmap_rules.xml](../rules/linux/1870-linux_nmap_rules.xml) | 233402 | 1 | Host changes in nmap output |
| [1890-linux_panchan_botnet_rules.xml](../rules/linux/1890-linux_panchan_botnet_rules.xml) | 142022–142027 | 4 | Panchan botnet signs from panchan_detect.sh |
| [1920-linux_ssh_private_key_rules.xml](../rules/linux/1920-linux_ssh_private_key_rules.xml) | 119910–119914 | 5 | Private SSH keys created, changed, read or deleted |
| [1980-linux_ebpf_rules.xml](../rules/linux/1980-linux_ebpf_rules.xml) | 115000–115007 | 8 | eBPF programs outside the baseline |
| [2590-vaultwarden_auth_rules.xml](../rules/linux/2590-vaultwarden_auth_rules.xml) | 120300–120302 | 3 | Vaultwarden logins |
| [2700-linux_privilege_escalation_fim_rules.xml](../rules/linux/2700-linux_privilege_escalation_fim_rules.xml) | 639600–639605 | 6 | SUID files, sudoers, loader paths, cron |

### mail

Mail servers.

| File | IDs | Rules | Content |
|---|---|---|---|
| [2730-dovecot_login_rules.xml](../rules/mail/2730-dovecot_login_rules.xml) | 640000–640001 | 2 | Dovecot logins from the network |

### network-devices

Switches, wireless, TACACS+.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1750-unifi_devices_rules.xml](../rules/network-devices/1750-unifi_devices_rules.xml) | 106000–106399 | 14 | UniFi access points and switches |
| [1770-cisco_ios_extended_rules.xml](../rules/network-devices/1770-cisco_ios_extended_rules.xml) | 103000–103299 | 12 | Cisco IOS: web and SSH logins, brute force |
| [1780-cisco_nxos_rules.xml](../rules/network-devices/1780-cisco_nxos_rules.xml) | 110020–110031 | 12 | Cisco NX-OS: accounts, sessions, interfaces |
| [1830-cisco_amp_rules.xml](../rules/network-devices/1830-cisco_amp_rules.xml) | 177110–177114 | 5 | Cisco AMP events by severity |
| [1860-meraki_flows_rules.xml](../rules/network-devices/1860-meraki_flows_rules.xml) | 132302–132304 | 3 | Meraki denied flows |
| [1930-tacacs_ng_rules.xml](../rules/network-devices/1930-tacacs_ng_rules.xml) | 629150–629157 | 8 | tac_plus-ng authentication and authorization |
| [2100-juniper_srx_rules.xml](../rules/network-devices/2100-juniper_srx_rules.xml) | 200910–200912 | 3 | Juniper SRX sessions and alerts |
| [2110-juniper_kmd_rules.xml](../rules/network-devices/2110-juniper_kmd_rules.xml) | 200920–200924 | 5 | Juniper SRX IKE negotiation errors |
| [2300-meraki_events_rules.xml](../rules/network-devices/2300-meraki_events_rules.xml) | 120200–121352 | 34 | Meraki VPN, wireless and appliance events |
| [2550-tacacs_accounting_rules.xml](../rules/network-devices/2550-tacacs_accounting_rules.xml) | 400010–629107 | 16 | TACACS+ accounting: disruptive commands, configuration changes |
| [2560-unifi_security_rules.xml](../rules/network-devices/2560-unifi_security_rules.xml) | 350000–353002 | 22 | UniFi SSH access and client events |
| [2570-unifi_controller_rules.xml](../rules/network-devices/2570-unifi_controller_rules.xml) | 111550–111560 | 6 | UniFi controller CEF events |
| [2580-unifi_udm_rules.xml](../rules/network-devices/2580-unifi_udm_rules.xml) | 100400–100404 | 5 | UniFi Dream Machine denied flows |
| [8080-network_devices_graylog_rules.xml](../rules/network-devices/8080-network_devices_graylog_rules.xml) | 623000–623067 | 41 | Cisco, HPE, NVIDIA and Cumulus messages relayed by Graylog |
| [8110-cumulus_nvue_rules.xml](../rules/network-devices/8110-cumulus_nvue_rules.xml) | 627000–627043 | 14 | Cumulus Linux NVUE commands, bonds, routes |
| [8130-tacacs_plus_daemon_rules.xml](../rules/network-devices/8130-tacacs_plus_daemon_rules.xml) | 629000–629031 | 15 | tac_plus logins, enable mode, malformed packets |
| [8160-ibm_switch_os_rules.xml](../rules/network-devices/8160-ibm_switch_os_rules.xml) | 635000–635007 | 8 | IBM Switch OS logins and brute force |

### network-ids

Suricata, Snort, Arkime, sFlow.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1000-suricata_events_rules.xml](../rules/network-ids/1000-suricata_events_rules.xml) | 86602–182013 | 13 | Suricata EVE event types, repeated alerts, exclusions for known scanners |
| [1740-arkime_viewer_capture_rules.xml](../rules/network-ids/1740-arkime_viewer_capture_rules.xml) | 100250–100269 | 20 | Arkime capture and viewer health |
| [2090-ids_snort_rules.xml](../rules/network-ids/2090-ids_snort_rules.xml) | 20100–20162 | 7 | Generic IDS rules instead of the excluded stock file 0240 |
| [2440-sflow_flows_rules.xml](../rules/network-ids/2440-sflow_flows_rules.xml) | 100270–100277 | 7 | sFlow: egress to suspicious ports, lateral movement |
| [2600-suricata_ids_wazuh_rules.xml](../rules/network-ids/2600-suricata_ids_wazuh_rules.xml) | 100220–100224 | 5 | Suricata scans, brute force, bad reputation |

### threat-intel

MISP, Shodan, Shadowserver, sandbox, malware families.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1050-cape_sandbox_rules.xml](../rules/threat-intel/1050-cape_sandbox_rules.xml) | 100820–100839 | 17 | CAPE sandbox: detonation network events, task status, guest failures |
| [1060-bbot_easm_rules.xml](../rules/threat-intel/1060-bbot_easm_rules.xml) | 100840–147095 | 32 | BBOT external attack surface findings: ports, technologies, vulnerabilities |
| [2160-misp_canary_rules.xml](../rules/threat-intel/2160-misp_canary_rules.xml) | 102260–102261 | 2 | Canary indicators and names from MISP |
| [2310-misp_ioc_enrichment_rules.xml](../rules/threat-intel/2310-misp_ioc_enrichment_rules.xml) | 102280–102287 | 8 | IOC matches returned by custom-misp and the MISP feed |
| [2410-malware_revstealer_rules.xml](../rules/threat-intel/2410-malware_revstealer_rules.xml) | 117300–117316 | 17 | REVSTEALER behaviour |
| [2430-malware_salat_stealer_rules.xml](../rules/threat-intel/2430-malware_salat_stealer_rules.xml) | 100601–100606 | 6 | Salat stealer behaviour |
| [2460-shadowserver_reports_rules.xml](../rules/threat-intel/2460-shadowserver_reports_rules.xml) | 173100–173107 | 8 | Shadowserver reports by severity |
| [2470-shodan_exposure_rules.xml](../rules/threat-intel/2470-shodan_exposure_rules.xml) | 110500–110522 | 21 | New ports, certificates and CVEs seen by Shodan |
| [8040-artex_ioc_rules.xml](../rules/threat-intel/8040-artex_ioc_rules.xml) | 618011–618014 | 4 | Addresses of the ARTEX attack framework |
| [8050-artex_activity_rules.xml](../rules/threat-intel/8050-artex_activity_rules.xml) | 618001–618062 | 24 | ARTEX behaviour in web and firewall logs |

### tuning

Suppressions and changed levels.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1420-exim_scanner_noise_rules.xml](../rules/tuning/1420-exim_scanner_noise_rules.xml) | 617001 | 1 | Exim: binary scanner probes that the stock rule reports as an overflow |
| [1910-windows_winlogon_suppressions_rules.xml](../rules/tuning/1910-windows_winlogon_suppressions_rules.xml) | 122003–122004 | 2 | Mutes health mailbox and computer account logons |
| [2020-soc_exclusions_rules.xml](../rules/tuning/2020-soc_exclusions_rules.xml) | 900001–900148 | 84 | Known harmless Windows, Sysmon and web events |
| [2080-dns_fp_storm_tuning_rules.xml](../rules/tuning/2080-dns_fp_storm_tuning_rules.xml) | 201019–201922 | 7 | Rewrites rules that flooded on Kerberos and DNS noise |
| [2190-web_xss_fp_tuning_rules.xml](../rules/tuning/2190-web_xss_fp_tuning_rules.xml) | 500354 | 1 | Encoded API parameters that look like XSS |
| [2250-soc_overrides_rules.xml](../rules/tuning/2250-soc_overrides_rules.xml) | 202–154003 | 22 | Changed levels of stock rules |
| [2400-windows_scriptblock_no_full_log_rules.xml](../rules/tuning/2400-windows_scriptblock_no_full_log_rules.xml) | 270234 | 1 | PowerShell execution policy bypass |
| [2500-squid_fp_tuning_rules.xml](../rules/tuning/2500-squid_fp_tuning_rules.xml) | 935003 | 1 | Squid errors from known clients |
| [2510-soc_suppressions_rules.xml](../rules/tuning/2510-soc_suppressions_rules.xml) | 91534–91707 | 10 | Office 365 informational events |
| [2520-sysmon_level0_overrides_rules.xml](../rules/tuning/2520-sysmon_level0_overrides_rules.xml) | 61600–92300 | 48 | Changed levels of stock Sysmon rules |
| [7000-analyst_fp_tuning_rules.xml](../rules/tuning/7000-analyst_fp_tuning_rules.xml) | 2501–270735 | 9 | Rules narrowed after triage: DCSync, VSS, Log4j, MISP |
| [7010-vmware_esxi_attribution_tuning_rules.xml](../rules/tuning/7010-vmware_esxi_attribution_tuning_rules.xml) | 111069–111076 | 8 | Known vCenter automation accounts, by address |
| [7020-vmware_esxi_noise_overrides_rules.xml](../rules/tuning/7020-vmware_esxi_noise_overrides_rules.xml) | 111060–111068 | 9 | ESXi service noise |
| [7040-wazuh_command_output_tuning_rules.xml](../rules/tuning/7040-wazuh_command_output_tuning_rules.xml) | 530100–530101 | 2 | Mutes df output |
| [8800-account_noise_tuning_rules.xml](../rules/tuning/8800-account_noise_tuning_rules.xml) | 270627–290050 | 12 | Service accounts of monitoring and backup |
| [8810-weekly_triage_tuning_rules.xml](../rules/tuning/8810-weekly_triage_tuning_rules.xml) | 60159–841120 | 12 | Rules corrected in weekly triage |
| [8820-global_noise_tuning_rules.xml](../rules/tuning/8820-global_noise_tuning_rules.xml) | 60011–299066 | 62 | Common noise: Docker, Windows errors, DNS |

### virtualization

VMware, KVM, Proxmox.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1370-hypervisor_isolation_rules.xml](../rules/virtualization/1370-hypervisor_isolation_rules.xml) | 610001–610953 | 56 | KVM and QEMU guest escape signals, AppArmor, telemetry coverage |
| [2000-vmware_esxi_rules.xml](../rules/virtualization/2000-vmware_esxi_rules.xml) | 111010–111035 | 26 | ESXi logins, commands, deleted files |
| [2010-vmware_vcenter_nsx_rules.xml](../rules/virtualization/2010-vmware_vcenter_nsx_rules.xml) | 111040–111077 | 20 | vCenter attacks and NSX Edge firewall |
| [2670-proxmox_ve_rules.xml](../rules/virtualization/2670-proxmox_ve_rules.xml) | 639200–639206 | 7 | Proxmox VE: root logins, destroyed guests, storage |
| [8090-vmware_vcsa_rules.xml](../rules/virtualization/8090-vmware_vcsa_rules.xml) | 625000–625052 | 43 | vCenter appliance: directory, VAMI, privileged commands |
| [8100-vmware_appliance_auth_rules.xml](../rules/virtualization/8100-vmware_appliance_auth_rules.xml) | 626000–626015 | 16 | SSH, sudo and su on VMware appliances |
| [8120-vmware_vcenter_access_rules.xml](../rules/virtualization/8120-vmware_vcenter_access_rules.xml) | 628000–628004 | 5 | vCenter API sessions and rejected requests |

### vulnerability

Scanners and vulnerability enrichment.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1170-asset_mapper_rules.xml](../rules/vulnerability/1170-asset_mapper_rules.xml) | 111200–111222 | 20 | Asset inventory changes and findings from an external asset mapper |
| [1500-tenable_sc_syslog_rules.xml](../rules/vulnerability/1500-tenable_sc_syslog_rules.xml) | 893100–893102 | 3 | Tenable Security Center alerts over syslog |
| [1810-vulnerability_detector_rules.xml](../rules/vulnerability/1810-vulnerability_detector_rules.xml) | 107700–323507 | 9 | Vulnerability Detector results by severity, findings without a fix muted |
| [1990-vulnerability_epss_rules.xml](../rules/vulnerability/1990-vulnerability_epss_rules.xml) | 910200–910213 | 11 | Vulnerabilities enriched with EPSS, CVSS and CISA KEV |
| [2320-nessus_scanner_rules.xml](../rules/vulnerability/2320-nessus_scanner_rules.xml) | 893001–893004 | 4 | Nessus findings by risk |
| [2350-nmap_scan_rules.xml](../rules/vulnerability/2350-nmap_scan_rules.xml) | 107000–107005 | 6 | Nmap service discovery results |
| [2380-pentest_tools_rules.xml](../rules/vulnerability/2380-pentest_tools_rules.xml) | 201000 | 1 | Pentest-Tools.com findings |

### wazuh

Wazuh itself.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1380-wazuh_archives_gap_rules.xml](../rules/wazuh/1380-wazuh_archives_gap_rules.xml) | 612001–612040 | 8 | Events that stock rules leave without an alert: file system errors, stopped audit, fail2ban failures |
| [1440-wazuh_log_backup_rules.xml](../rules/wazuh/1440-wazuh_log_backup_rules.xml) | 624000–624023 | 14 | Results of wazuh-log-backup.sh and of an asset ingest sweep |
| [2280-wazuh_manager_logs_rules.xml](../rules/wazuh/2280-wazuh_manager_logs_rules.xml) | 500010 | 1 | Duplicate agent enrolment |
| [2340-wazuh_agent_enrollment_rules.xml](../rules/wazuh/2340-wazuh_agent_enrollment_rules.xml) | 100240–100241 | 2 | New agents found by the new-agent detector |
| [2480-wazuh_silent_agent_rules.xml](../rules/wazuh/2480-wazuh_silent_agent_rules.xml) | 100230–100232 | 3 | Agents that stopped sending events |
| [7030-wazuh_command_output_rules.xml](../rules/wazuh/7030-wazuh_command_output_rules.xml) | 530–80789 | 4 | Output of monitored commands, audit watches |
| [8140-wazuh_syscollector_ports_rules.xml](../rules/wazuh/8140-wazuh_syscollector_ports_rules.xml) | 632000–632031 | 20 | New and removed listening ports |

### web

HAProxy, WordPress, PHP, IIS, Traefik, Squid.

| File | IDs | Rules | Content |
|---|---|---|---|
| [0019-haproxy_base_rules.xml](../rules/web/0019-haproxy_base_rules.xml) | 800001 | 1 | HAProxy base rule for successful requests; loads early so stock rules can build on it |
| [0300-php2shell_kernel_rules.xml](../rules/web/0300-php2shell_kernel_rules.xml) | 100870–100875 | 6 | PHP worker crashes in kernel and PHP-FPM logs, probes for the upload_progress flaw |
| [0301-php2shell_community_rules.xml](../rules/web/0301-php2shell_community_rules.xml) | 101011–101087 | 46 | PHP2Shell exploitation stages: poisoned session files, webshell drops, scanner traffic |
| [0366-php_upload_progress_rules.xml](../rules/web/0366-php_upload_progress_rules.xml) | 100876–100893 | 9 | upload_progress proof-of-concept markers, PHP upstream failures, new PHP files in the web root |
| [0900-php_upload_progress_audit_rules.xml](../rules/web/0900-php_upload_progress_audit_rules.xml) | 100890–100891 | 2 | Commands and shells started by the web server account (auditd) |
| [0950-wordpress_attacks_rules.xml](../rules/web/0950-wordpress_attacks_rules.xml) | 100930–100964 | 35 | WordPress attack tools, SQL injection, webshell paths, PHP files written to uploads |
| [1080-php2shell_suricata_rules.xml](../rules/web/1080-php2shell_suricata_rules.xml) | 100884–100885 | 2 | Suricata view of the PHP upload_progress attack and exposed PHP versions |
| [1360-wordpress_state_rules.xml](../rules/web/1360-wordpress_state_rules.xml) | 609000–609090 | 55 | WordPress state changes: plugins, users, files, integrity |
| [1480-haproxy_web_rules.xml](../rules/web/1480-haproxy_web_rules.xml) | 800002–841171 | 46 | HAProxy HTTP status rules and WAF denials |
| [1680-modsecurity_waf_rules.xml](../rules/web/1680-modsecurity_waf_rules.xml) | 100099 | 1 | Repeated ModSecurity blocks from one address |
| [1940-web_attacks_rules.xml](../rules/web/1940-web_attacks_rules.xml) | 206101–206105 | 5 | Nikto, WPScan, xmlrpc.php attacks |
| [2390-php2shell_web_rules.xml](../rules/web/2390-php2shell_web_rules.xml) | 100200–100898 | 12 | PHP memory exhaustion before and web shells after a PHP2Shell attack |
| [2490-squid_egress_rules.xml](../rules/web/2490-squid_egress_rules.xml) | 360000–360020 | 6 | Squid: tunnels to raw addresses and unusual ports |
| [8000-traefik_web_apps_rules.xml](../rules/web/8000-traefik_web_apps_rules.xml) | 605001–605003 | 3 | Traefik: file inclusion, traversal, SQL injection |
| [8150-iis_telemetry_rules.xml](../rules/web/8150-iis_telemetry_rules.xml) | 633000–633051 | 16 | IIS exploitation, w3wp.exe children, machine keys |

### windows

Windows, Active Directory, Sysmon.

| File | IDs | Rules | Content |
|---|---|---|---|
| [1180-windows_chainsaw_rules.xml](../rules/windows/1180-windows_chainsaw_rules.xml) | 200001–200008 | 8 | Chainsaw (Sigma over event logs) results from a scheduled hunt |
| [1190-sysmon_reload_rules.xml](../rules/windows/1190-sysmon_reload_rules.xml) | 200070 | 1 | Sysmon rules reloaded |
| [1300-windows_logon_sessions_rules.xml](../rules/windows/1300-windows_logon_sessions_rules.xml) | 391570 | 1 | Snapshot of Windows logon sessions (logonsessions.ps1) |
| [1350-windows_powershell_rules.xml](../rules/windows/1350-windows_powershell_rules.xml) | 604000–604002 | 3 | Offensive tool names, download cradles and AMSI bypass in script blocks |
| [1550-sysmon_mitre_event01_rules.xml](../rules/windows/1550-sysmon_mitre_event01_rules.xml) | 100100–100509 | 96 | Sysmon process creation mapped to ATT&CK |
| [1560-sysmon_mitre_event10_rules.xml](../rules/windows/1560-sysmon_mitre_event10_rules.xml) | 109101–109113 | 13 | Sysmon process access |
| [1570-sysmon_mitre_event11_rules.xml](../rules/windows/1570-sysmon_mitre_event11_rules.xml) | 110101–110111 | 11 | Sysmon file creation |
| [1580-sysmon_mitre_event12_rules.xml](../rules/windows/1580-sysmon_mitre_event12_rules.xml) | 111101–111140 | 40 | Sysmon registry keys created and deleted |
| [1590-sysmon_mitre_event13_rules.xml](../rules/windows/1590-sysmon_mitre_event13_rules.xml) | 112101–112140 | 40 | Sysmon registry values set |
| [1600-sysmon_mitre_event14_rules.xml](../rules/windows/1600-sysmon_mitre_event14_rules.xml) | 113101–113140 | 40 | Sysmon registry renames |
| [1610-sysmon_mitre_event15_rules.xml](../rules/windows/1610-sysmon_mitre_event15_rules.xml) | 114101–114102 | 2 | Sysmon alternate data streams |
| [1620-sysmon_mitre_event17_rules.xml](../rules/windows/1620-sysmon_mitre_event17_rules.xml) | 116101–116106 | 6 | Sysmon named pipe created |
| [1630-sysmon_mitre_event18_rules.xml](../rules/windows/1630-sysmon_mitre_event18_rules.xml) | 117101–117106 | 6 | Sysmon named pipe connected |
| [1640-sysmon_mitre_event02_rules.xml](../rules/windows/1640-sysmon_mitre_event02_rules.xml) | 101101 | 1 | Sysmon file creation time changed |
| [1650-sysmon_mitre_event22_rules.xml](../rules/windows/1650-sysmon_mitre_event22_rules.xml) | 121101–121103 | 3 | Sysmon DNS queries |
| [1660-sysmon_mitre_event03_rules.xml](../rules/windows/1660-sysmon_mitre_event03_rules.xml) | 102101–102502 | 40 | Sysmon network connections |
| [1670-sysmon_mitre_event07_rules.xml](../rules/windows/1670-sysmon_mitre_event07_rules.xml) | 106101–106119 | 19 | Sysmon image loads |
| [1690-activedirectory_inventory_rules.xml](../rules/windows/1690-activedirectory_inventory_rules.xml) | 201010–201029 | 20 | AD inventory results, DCSync, privileged groups, NTLM audit |
| [1700-activedirectory_security_rules.xml](../rules/windows/1700-activedirectory_security_rules.xml) | 410001–411014 | 44 | Unusual AD logons, account changes, cleared logs |
| [1900-windows_rdp_rules.xml](../rules/windows/1900-windows_rdp_rules.xml) | 999000–999004 | 5 | RDP sessions from the Local Session Manager log |
| [1950-windows_defender_rules.xml](../rules/windows/1950-windows_defender_rules.xml) | 110003–180806 | 13 | Microsoft Defender outbreaks, outdated or disabled protection |
| [2270-windows_extended_rules.xml](../rules/windows/2270-windows_extended_rules.xml) | 210000–210081 | 81 | Hyper-V, firewall, event log and shadow copy events |
| [2420-windows_rogueplanet_rules.xml](../rules/windows/2420-windows_rogueplanet_rules.xml) | 100801–100807 | 7 | RoguePlanet privilege escalation chain |
| [2530-sysmon_process_anomalies_rules.xml](../rules/windows/2530-sysmon_process_anomalies_rules.xml) | 210044–255074 | 67 | Suspicious command lines: regsvr32, rundll32, bitsadmin and others |
| [2540-sysmon_health_check_rules.xml](../rules/windows/2540-sysmon_health_check_rules.xml) | 119550–119575 | 6 | Results of the Sysmon check on endpoints |
| [2610-sysmon_windows_ca_rules.xml](../rules/windows/2610-sysmon_windows_ca_rules.xml) | 220270 | 1 | Sysmon state on certificate authorities |
| [2620-sysmon_extended_events_rules.xml](../rules/windows/2620-sysmon_extended_events_rules.xml) | 61644–410036 | 16 | Sysmon WMI, driver and process tampering events |
| [2630-windows_asr_rules.xml](../rules/windows/2630-windows_asr_rules.xml) | 170700–170706 | 7 | Attack surface reduction blocks and rule changes |
| [2640-sysmon_sensor_health_rules.xml](../rules/windows/2640-sysmon_sensor_health_rules.xml) | 639300–639303 | 4 | Sysmon stopped, failed or reconfigured |
| [2680-sysmon_extortion_activity_rules.xml](../rules/windows/2680-sysmon_extortion_activity_rules.xml) | 639400–639419 | 20 | Tools and folders used by extortion groups |
| [2690-sysmon_privilege_escalation_rules.xml](../rules/windows/2690-sysmon_privilege_escalation_rules.xml) | 639500–639502 | 3 | Unquoted service paths, AlwaysInstallElevated |
| [2710-windows_remote_access_tool_rules.xml](../rules/windows/2710-windows_remote_access_tool_rules.xml) | 639700–639701 | 2 | Remote access tools installed as a service |
| [2720-sysmon_persistence_rules.xml](../rules/windows/2720-sysmon_persistence_rules.xml) | 639900–639909 | 10 | Registry and library persistence |

## Decoders

| Directory | Files |
|---|---|
| active-response | [0000-ar_gate_abs_path](../decoders/active-response/0000-ar_gate_abs_path_decoders.xml) |
| ai | [0004-nvidia_dcgm](../decoders/ai/0004-nvidia_dcgm_decoders.xml), [0017-ai_litellm](../decoders/ai/0017-ai_litellm_decoders.xml), [1070-ai_inference_gateway](../decoders/ai/1070-ai_inference_gateway_decoders.xml), [1080-ai_security](../decoders/ai/1080-ai_security_decoders.xml), [1140-claude_code_otel](../decoders/ai/1140-claude_code_otel_decoders.xml), [1600-shadow_ai_mcp](../decoders/ai/1600-shadow_ai_mcp_decoders.xml) |
| backup | [1060-veeam_backup](../decoders/backup/1060-veeam_backup_decoders.xml), [1250-veeam_backup_legacy](../decoders/backup/1250-veeam_backup_legacy_decoders.xml) |
| cloud-identity | [1050-entra_id_signins](../decoders/cloud-identity/1050-entra_id_signins_decoders.xml), [1420-keycloak_master](../decoders/cloud-identity/1420-keycloak_master_decoders.xml), [1430-keycloak_parent](../decoders/cloud-identity/1430-keycloak_parent_decoders.xml), [1470-cloud_services](../decoders/cloud-identity/1470-cloud_services_decoders.xml) |
| containers | [0005-kubernetes_calico](../decoders/containers/0005-kubernetes_calico_decoders.xml), [0006-kubernetes_pods](../decoders/containers/0006-kubernetes_pods_decoders.xml), [0007-kubernetes_kyverno](../decoders/containers/0007-kubernetes_kyverno_decoders.xml), [0009-falco_syslog](../decoders/containers/0009-falco_syslog_decoders.xml), [0010-etcd_cluster](../decoders/containers/0010-etcd_cluster_decoders.xml), [0377-trivy_scan_status](../decoders/containers/0377-trivy_scan_status_decoders.xml), [0485-falco_text](../decoders/containers/0485-falco_text_decoders.xml), [1000-kyverno_controller](../decoders/containers/1000-kyverno_controller_decoders.xml), [1010-calico_felix](../decoders/containers/1010-calico_felix_decoders.xml), [1170-docker_containers](../decoders/containers/1170-docker_containers_decoders.xml), [1290-docker_log](../decoders/containers/1290-docker_log_decoders.xml), [1440-kubernetes_syslog](../decoders/containers/1440-kubernetes_syslog_decoders.xml), [1460-kubernetes_k3s_container](../decoders/containers/1460-kubernetes_k3s_container_decoders.xml), [1490-kubernetes_trivy_kyverno](../decoders/containers/1490-kubernetes_trivy_kyverno_decoders.xml), [1500-kubernetes_trivy_json](../decoders/containers/1500-kubernetes_trivy_json_decoders.xml), [1510-linux_tetragon_health](../decoders/containers/1510-linux_tetragon_health_decoders.xml) |
| databases | [0011-patroni](../decoders/databases/0011-patroni_decoders.xml), [0012-vip_manager](../decoders/databases/0012-vip_manager_decoders.xml), [0376-mysql8_errorlog](../decoders/databases/0376-mysql8_errorlog_decoders.xml), [1540-mariadb_audit](../decoders/databases/1540-mariadb_audit_decoders.xml), [1590-postgresql](../decoders/databases/1590-postgresql_decoders.xml) |
| dns | [0399-pdns_recursor](../decoders/dns/0399-pdns_recursor_decoders.xml), [1260-dns_bind](../decoders/dns/1260-dns_bind_decoders.xml), [1270-dns_tunneling_monitor](../decoders/dns/1270-dns_tunneling_monitor_decoders.xml), [1280-dns_dnsmasq](../decoders/dns/1280-dns_dnsmasq_decoders.xml), [1580-dns_passivedns](../decoders/dns/1580-dns_passivedns_decoders.xml) |
| fortigate | [0100-fortigate_base](../decoders/fortigate/0100-fortigate_base_decoders.xml), [1320-fortigate_v7_fields](../decoders/fortigate/1320-fortigate_v7_fields_decoders.xml), [1330-fortigate_ports](../decoders/fortigate/1330-fortigate_ports_decoders.xml), [1340-fortigate_trapmgr](../decoders/fortigate/1340-fortigate_trapmgr_decoders.xml), [1350-fortigate_dhcp](../decoders/fortigate/1350-fortigate_dhcp_decoders.xml), [1360-fortigate_versions](../decoders/fortigate/1360-fortigate_versions_decoders.xml) |
| general | [1450-soc_general](../decoders/general/1450-soc_general_decoders.xml), [1480-cross_platform](../decoders/general/1480-cross_platform_decoders.xml) |
| linux | [0013-linux_nslcd](../decoders/linux/0013-linux_nslcd_decoders.xml), [0014-linux_rsyslogd_action](../decoders/linux/0014-linux_rsyslogd_action_decoders.xml), [0141-linux_lkrg](../decoders/linux/0141-linux_lkrg_decoders.xml), [0380-bmc_rfc5424](../decoders/linux/0380-bmc_rfc5424_decoders.xml), [1020-linux_gtfobins](../decoders/linux/1020-linux_gtfobins_decoders.xml), [1160-linux_bash_history](../decoders/linux/1160-linux_bash_history_decoders.xml), [1190-linux_ping](../decoders/linux/1190-linux_ping_decoders.xml), [1520-macos_system](../decoders/linux/1520-macos_system_decoders.xml), [1680-vaultwarden_auth](../decoders/linux/1680-vaultwarden_auth_decoders.xml) |
| mail | [1710-dovecot_login](../decoders/mail/1710-dovecot_login_decoders.xml) |
| network-devices | [0396-network_devices_graylog](../decoders/network-devices/0396-network_devices_graylog_decoders.xml), [0397-cumulus_nvue](../decoders/network-devices/0397-cumulus_nvue_decoders.xml), [0398-ibm_switch_os](../decoders/network-devices/0398-ibm_switch_os_decoders.xml), [0398-tacacs_plus_daemon](../decoders/network-devices/0398-tacacs_plus_daemon_decoders.xml), [1100-unifi_devices](../decoders/network-devices/1100-unifi_devices_decoders.xml), [1120-cisco_ios_extended](../decoders/network-devices/1120-cisco_ios_extended_decoders.xml), [1130-cisco_ios](../decoders/network-devices/1130-cisco_ios_decoders.xml), [1150-unifi_syn_flood](../decoders/network-devices/1150-unifi_syn_flood_decoders.xml), [1180-meraki_flows_urls](../decoders/network-devices/1180-meraki_flows_urls_decoders.xml), [1200-tacacs_ng](../decoders/network-devices/1200-tacacs_ng_decoders.xml), [1220-unifi_udm](../decoders/network-devices/1220-unifi_udm_decoders.xml), [1380-dhcp_isc](../decoders/network-devices/1380-dhcp_isc_decoders.xml), [1390-juniper_srx](../decoders/network-devices/1390-juniper_srx_decoders.xml), [1400-juniper_junos](../decoders/network-devices/1400-juniper_junos_decoders.xml), [1410-juniper_kmd](../decoders/network-devices/1410-juniper_kmd_decoders.xml), [1550-meraki_events](../decoders/network-devices/1550-meraki_events_decoders.xml), [1610-tacacs_accounting](../decoders/network-devices/1610-tacacs_accounting_decoders.xml), [1620-unifi_cef](../decoders/network-devices/1620-unifi_cef_decoders.xml), [1630-unifi_dropbear](../decoders/network-devices/1630-unifi_dropbear_decoders.xml), [1640-unifi_wifi](../decoders/network-devices/1640-unifi_wifi_decoders.xml), [1650-unifi_generic](../decoders/network-devices/1650-unifi_generic_decoders.xml), [1660-unifi_controller](../decoders/network-devices/1660-unifi_controller_decoders.xml), [1670-unifi_events](../decoders/network-devices/1670-unifi_events_decoders.xml) |
| network-ids | [1090-arkime_viewer_capture](../decoders/network-ids/1090-arkime_viewer_capture_decoders.xml), [1230-suricata_ddos_json](../decoders/network-ids/1230-suricata_ddos_json_decoders.xml), [1700-suricata_wazuh_json_extra](../decoders/network-ids/1700-suricata_wazuh_json_extra_decoders.xml) |
| threat-intel | [1110-cape_sandbox](../decoders/threat-intel/1110-cape_sandbox_decoders.xml) |
| virtualization | [0370-vmware_vcenter_access](../decoders/virtualization/0370-vmware_vcenter_access_decoders.xml), [0397-vmware_appliance_auth](../decoders/virtualization/0397-vmware_appliance_auth_decoders.xml), [0398-vmware_vcsa](../decoders/virtualization/0398-vmware_vcsa_decoders.xml), [1040-hypervisor_libvirt](../decoders/virtualization/1040-hypervisor_libvirt_decoders.xml), [1310-vmware_esxi](../decoders/virtualization/1310-vmware_esxi_decoders.xml) |
| vulnerability | [0001-vulnerability_logs](../decoders/vulnerability/0001-vulnerability_logs_decoders.xml), [0020-tenable_sc_syslog](../decoders/vulnerability/0020-tenable_sc_syslog_decoders.xml), [1570-nessus_scanner](../decoders/vulnerability/1570-nessus_scanner_decoders.xml) |
| wazuh | [0397-wazuh_log_backup](../decoders/wazuh/0397-wazuh_log_backup_decoders.xml), [1240-wazuh_authd](../decoders/wazuh/1240-wazuh_authd_decoders.xml) |
| web | [0002-kubernetes_web_accesslog](../decoders/web/0002-kubernetes_web_accesslog_decoders.xml), [0003-kubernetes_web_accesslog_short](../decoders/web/0003-kubernetes_web_accesslog_short_decoders.xml), [0381-iis_w3c_methods](../decoders/web/0381-iis_w3c_methods_decoders.xml), [0510-haproxy_base](../decoders/web/0510-haproxy_base_decoders.xml), [1030-traefik_web_apps](../decoders/web/1030-traefik_web_apps_decoders.xml), [1210-traefik_basic](../decoders/web/1210-traefik_basic_decoders.xml), [1370-haproxy_docker](../decoders/web/1370-haproxy_docker_decoders.xml) |
| windows | [1530-windows_ransomware](../decoders/windows/1530-windows_ransomware_decoders.xml), [1560-windows_defender](../decoders/windows/1560-windows_defender_decoders.xml) |
