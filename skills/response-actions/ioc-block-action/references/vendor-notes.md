# IOC block: per-platform notes

No vendor is required. Map `fw.block_indicator`, `edr.add_ioc_block` and `email.block_sender` in
`capabilities.yaml`. Labels are common console/API names; confirm against your version's documentation.
Use one dedicated SOC/incident list per platform so entries are auditable and removable.

## Firewalls / NGFW
| Platform | Mechanism | Expiry support | Notes |
|---|---|---|---|
| Palo Alto Networks (PAN-OS, Panorama, Strata/Prisma Access) | External Dynamic List (EDL: IP/domain/URL) referenced by a deny rule; or Dynamic Address Group via tags (User-ID/XML API `register` with `timeout`) | DAG tag registration timeout; EDL entries managed by you | EDL refresh interval (5 min–daily) delays enforcement; commit needed for rule changes, not for EDL content |
| Fortinet FortiGate / FortiManager | External Threat Feed (IP/domain/URL) or address group + deny policy; FortiAnalyzer/FortiSOAR "ban IP" (quarantine with duration) | Banned IP duration | Threat feed refresh interval |
| Check Point (Quantum, Smart-1, Harmony) | Custom IOC feed / Threat Prevention custom intelligence; Suspicious Activity Monitoring (SAM) rules with expiry | SAM timeout | Policy install needed for rulebase changes |
| Cisco Secure Firewall (FTD/FMC) | Security Intelligence custom lists/feeds (IP, DNS, URL) | Feed-managed | Deploy required |
| Juniper SRX | Dynamic address feeds (SecIntel/Policy Enforcer) | Feed-managed | |
| Cloud: AWS Network Firewall / WAF IP sets, Azure Firewall threat intel / IP groups, GCP Cloud Armor / firewall policies | Managed lists | Manual | Use `cloud-resource-quarantine-action` for SG/NACL on our workloads |

## Secure web gateway / SSE
| Platform | Mechanism | Notes |
|---|---|---|
| Zscaler Internet Access | Custom URL category with action Block (URL Filtering), or Advanced Threat Protection blocklist (`/security/advanced/blacklistUrls`) | Activate changes after API edits |
| Netskope | URL list + Real-time Protection policy Block; "Threat Protection" custom hash list | Apply/push changes |
| Cloudflare Zero Trust (Gateway) | DNS / HTTP policies with a list (domains, URLs, IPs); Gateway lists API | Lists support many entries; changes propagate quickly |
| Palo Alto Prisma Access | Same as PAN-OS (EDL, custom URL category) | |
| Cisco Umbrella | Destination list (block) attached to policy | Domains/URLs/IPs |
| Forcepoint, Symantec/Broadcom WSS, Skyhigh (McAfee) SSE, iboss, Menlo | Custom block lists/categories | |
| Squid / on-prem proxy | ACL file + reload | Manual |

## DNS security / RPZ
| Platform | Mechanism |
|---|---|
| Infoblox (BloxOne Threat Defense / NIOS RPZ) | Custom list / local RPZ rule (NXDOMAIN, passthru, substitute to sinkhole) |
| Cisco Umbrella | Destination list |
| Cloudflare Gateway DNS, Akamai Secure Internet Access (ETP), Quad9-based services | Custom block list / policy |
| BIND / Unbound / Windows DNS | RPZ zone entry, `local-zone ... always_nxdomain`, DNS policy / Query Resolution Policy |
Use sinkhole substitution (an internal IP you log) to identify clients that still try to resolve.

## Edge / CDN (inbound blocks)
| Platform | Mechanism |
|---|---|
| Cloudflare | WAF custom rule or IP Access Rule (block/challenge), IP Lists |
| Akamai | Network Lists (IP/geo) attached to App & API Protector / Kona Site Defender; activate to staging then production |
| AWS WAF / Azure WAF / Cloud Armor | IP set / custom rule |
(Inbound attack blocking with rules → `waf-virtual-patch-action`.)

## EDR network/hash IOCs
Defender for Endpoint Indicators (IP, URL/domain, file; action Block/Warn/Audit; expiration date; network
blocking requires Network Protection in block mode); CrowdStrike IOC Management (domain/IPv4/IPv6/SHA-256/MD5;
`prevent`/`detect`; expiration); SentinelOne blocklist (hash) and Threat Intelligence IOCs; Cortex XDR IOC rules
(hash/IP/domain; block via EDL integration); Trend Vision One Suspicious Object list (with expiry); Kaspersky
"Prevent execution" (hash) and Web Threat Protection exclusions; Elastic blocklist (hash only) — network
blocks need host firewall rules or a network control.

## Email gateway
Exchange Online / Defender for Office 365 Tenant Allow/Block List (senders, domains, URLs, files; expiry
date or "never expire" with remove-after options); Google Workspace blocked senders / content compliance;
Proofpoint (Blocklist / Smart Search + TAP); Mimecast (Blocked Senders policy, URL Protection managed URLs);
Cisco Secure Email (Sender Group BLOCKLIST, URL filter). Details in `sender-block-action`.
