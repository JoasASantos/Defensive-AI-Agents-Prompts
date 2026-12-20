# Minimum events per source type

**Minimum** = required for core detections and IR lookbacks. **Recommended** = high value, add when budget allows.
**Filter candidates** = high volume, low detection value; filter only with a documented decision.
Field names: OCSF first, ECS second. Validate against your SIEM's data model (CIM, ASIM, UDM, ECS).
Never filter audit-tampering events.

## Common normalized fields (every source)
| Purpose | OCSF | ECS |
|---|---|---|
| Event time (UTC) | `time` | `@timestamp` |
| Ingest time | `metadata.logged_time` / processed time | `event.ingested` |
| Product / vendor | `metadata.product.name`, `metadata.product.vendor_name` | `observer.product`, `observer.vendor` |
| Event class / action | `class_uid`, `activity_id`, `type_uid` | `event.category`, `event.type`, `event.action` |
| Outcome | `status` / `status_id` | `event.outcome` |
| Actor user | `actor.user.name`, `actor.user.uid` | `user.name`, `user.id` |
| Device | `device.hostname`, `device.ip` | `host.name`, `host.ip` |
| Raw event | `raw_data` | `event.original` |

---

## 1. Windows (Security, System, PowerShell, other channels)

**Config prerequisites:** Advanced Audit Policy (not legacy), "Include command line in process creation events"
GPO, PowerShell Script Block Logging, Security log size ≥ 1 GB on DCs, forwarding via agent or WEF.

| Channel / Event ID | Meaning | Why | Tier |
|---|---|---|---|
| Security 4624 / 4625 | Logon success / failure (LogonType, IpAddress, AuthenticationPackage) | Brute force, lateral movement (type 3/10), pass-the-hash patterns | minimum |
| Security 4648 | Logon with explicit credentials | runas / lateral movement | minimum |
| Security 4672 | Special privileges assigned to new logon | Admin logon tracking | minimum |
| Security 4688 | Process creation (+ command line) | Execution if no EDR/Sysmon | minimum |
| Security 4697 / System 7045 | Service installed | PsExec-style lateral movement, persistence (T1543.003) | minimum |
| Security 4698 / 4699 / 4700 / 4701 / 4702 | Scheduled task created / deleted / enabled / disabled / updated | Persistence (T1053.005) | minimum |
| Security 4720, 4722, 4724, 4725, 4726, 4738, 4740 | Account created / enabled / password reset / disabled / deleted / changed / locked out | Account manipulation (T1098, T1136) | minimum |
| Security 4728, 4732, 4756 (and 4729, 4733, 4757) | Member added to (removed from) global / local / universal security group | Privilege escalation | minimum |
| Security 4768 / 4769 / 4771 / 4776 (DCs) | Kerberos TGT / service ticket / pre-auth failure / NTLM validation | Kerberoasting (4769 RC4 0x17), AS-REP roasting, spraying | minimum |
| Security 1102 / System 104 | Security log cleared / other log cleared | T1070.001 | minimum, never filter |
| Security 4719 | System audit policy changed | T1562.002 | minimum, never filter |
| Security 4662 (DCs, needs SACL) | Operation on AD object (replication GUIDs) | DCSync (T1003.006) | recommended |
| Security 5136 (DCs) | Directory object modified | GPO / ACL / SPN changes | recommended |
| Security 5140 / 5145 | Share accessed / detailed share access | Lateral movement, ADMIN$/C$ | recommended (5145 noisy: scope to admin shares) |
| PowerShell/Operational 4104 (4103) | Script block (module) logging | Obfuscated PowerShell (T1059.001) | minimum |
| TerminalServices-LocalSessionManager 21/24/25; RemoteConnectionManager 1149 | RDP session logon / disconnect / reconnect; RDP auth | T1021.001 | recommended |
| WMI-Activity/Operational 5861 | Permanent WMI event subscription | T1546.003 | recommended |
| Defender/Operational 1116, 1117, 5001, 5007 | Detection, action, real-time protection disabled, config changed | AV tamper (T1562.001) | minimum if Defender in use |
| Security 5156 / 5158, 4663 (broad SACLs), 4658 | WFP connection allowed, object access, handle close | Very high volume | filter candidates |

## 2. Sysmon

**Config prerequisites:** a maintained config (community baselines), hash algorithms set (SHA256 + IMPHASH),
config version tracked. Monitor Sysmon event 16 (config change) and service state.

| Event ID | Meaning | Tier |
|---|---|---|
| 1 | Process create (cmdline, parent, hashes, user, integrity) | minimum |
| 3 | Network connection (scope with config; can be noisy) | minimum |
| 7 | Image loaded | recommended, filter heavily (DLL sideloading hunts) |
| 8 | CreateRemoteThread | minimum |
| 10 | ProcessAccess (target lsass.exe, GrantedAccess) | minimum (scoped to lsass and sensitive targets) |
| 11 | FileCreate (startup folders, script/exe drops) | minimum (scoped) |
| 12 / 13 / 14 | Registry create-delete / value set / rename (Run keys, services, IFEO) | minimum (scoped) |
| 15 | FileCreateStreamHash (Zone.Identifier: Mark-of-the-Web) | recommended |
| 17 / 18 | Named pipe created / connected (C2 frameworks) | recommended |
| 19 / 20 / 21 | WMI filter / consumer / binding | minimum |
| 22 | DNS query (QueryName, process) | recommended (great for process-to-domain) |
| 23 / 26 | FileDelete archived / detected | recommended (23 needs archive dir sizing) |
| 25 | Process tampering (hollowing / herpaderping) | minimum |
| 4 / 16 / 255 | Sysmon service state / config change / error | minimum, never filter |

## 3. Linux (auditd + auth logs)

**Config prerequisites:** auditd rules (a maintained baseline ruleset), `-e 2` immutable in production after tuning,
`log_format = ENRICHED` (resolves uid/syscall names), backlog sized (`-b 8192` or more) to avoid lost events;
`/var/log/auth.log` or `/var/log/secure` and journald forwarding.

| Record / source | Rule / content | Why | Tier |
|---|---|---|---|
| `SYSCALL` + `EXECVE` + `PROCTITLE` | `-a always,exit -F arch=b64 -S execve -k exec` (and b32) | Command execution | minimum (filter noisy service accounts by auid) |
| `USER_AUTH`, `USER_LOGIN`, `USER_START`, `USER_END`, `CRED_ACQ` | PAM | Logons, brute force | minimum |
| `USER_CMD` | sudo commands | Privilege use | minimum |
| `ADD_USER`, `DEL_USER`, `ADD_GROUP`, `USER_CHAUTHTOK`, `USER_MGMT` | Account changes | T1136, T1098 | minimum |
| Watches `-w /etc/passwd -p wa`, `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/ssh/sshd_config`, `~/.ssh/authorized_keys` (root + users) | Identity files | T1098.004 | minimum |
| Watches on cron (`/etc/cron*`, `/var/spool/cron`), systemd units (`/etc/systemd/system`), `/etc/ld.so.preload`, `/etc/profile.d` | Persistence | T1053.003, T1543.002, T1574.006 | minimum |
| `-S init_module,finit_module,delete_module` | Kernel module load/unload | Rootkits (T1547.006) | minimum |
| `-S ptrace` | Process injection | T1055.008 | recommended |
| `CONFIG_CHANGE`, `DAEMON_END`, `DAEMON_ABORT` | auditd config / stop | T1562.012, tampering | minimum, never filter |
| `-S connect` (b64) | Outbound connections | Network per process | recommended, very noisy; scope to non-service uids |
| sshd (auth.log/secure) | Accepted/Failed password/publickey, key fingerprint, src IP | SSH brute force, key abuse | minimum |

## 4. Firewall / NGFW / VPN

**Config prerequisites:** log at session end (bytes/duration), log on deny rules including default/implicit deny,
send threat, URL and admin-audit logs; NTP; TLS syslog or API export.

| Log type | Minimum fields | Tier |
|---|---|---|
| Traffic (allow + deny) | src/dst IP, src/dst port, protocol, action, rule name/ID, zones/interfaces, NAT src/dst, bytes in/out, packets, duration, app-id, user-id (if any) | minimum |
| Threat / IPS | signature ID/name, severity, direction, action, CVE, PCAP ID | minimum |
| URL filtering (if enabled) | URL/host, category, action, user | recommended |
| VPN / remote access | user, source IP, assigned IP, auth result, MFA, client version, session start/end | minimum |
| Config / admin audit | admin user, source IP, change, commit | minimum, never filter |
| System (HA, log forwarding failures, license) | event, severity | recommended |
| Filter candidates | Allowed internal-to-internal high-volume flows (backup, storage replication) between known hosts; broadcast/multicast denies | filter with care |

OCSF: Network Activity (`class_uid` 4001): `src_endpoint.ip`, `dst_endpoint.port`, `connection_info.protocol_name`,
`traffic.bytes_in/out`, `disposition`. ECS: `source.ip`, `destination.port`, `network.transport`, `source.bytes`,
`destination.bytes`, `event.action`, `rule.name`.

## 5. Web proxy / SWG

| Field | OCSF (HTTP Activity 4002) | ECS |
|---|---|---|
| Time, client IP, user | `time`, `src_endpoint.ip`, `actor.user.name` | `@timestamp`, `source.ip`, `user.name` |
| URL, host, method, status | `http_request.url.*`, `http_request.http_method`, `http_response.code` | `url.full`, `url.domain`, `http.request.method`, `http.response.status_code` |
| Bytes in/out | `traffic.bytes_in/out` | `http.request.bytes`, `http.response.bytes` |
| User agent, referrer | `http_request.user_agent`, `http_request.referrer` | `user_agent.original`, `http.request.referrer` |
| Category, action, risk | `category`/`disposition` | `url.category` (custom), `event.action` |
| Content type, file name/hash (if inspected) | `http_response.content_type`, `file.*` | `http.response.mime_type`, `file.hash.sha256` |
| TLS inspected? SNI | `tls.sni` | `tls.client.server_name` |
Minimum: all allowed and blocked transactions including CONNECT tunnels. Filter candidates: health checks,
OS update CDNs (keep counts via summary index if possible). **Redact** credentials in URLs/query strings at ingest.

## 6. Identity provider (cloud IdP, AD FS, SSO)

| Log | Minimum content | Tier |
|---|---|---|
| Interactive sign-ins | user, app, IP, ASN/geo, device ID/compliance/join state, client app/user agent, auth protocol (flag legacy), result + failure code, MFA method/result, conditional access result, session/correlation ID | minimum |
| Non-interactive sign-ins (token refresh) | same | minimum (token theft / replay detection depends on it) |
| Service principal / workload identity sign-ins | app ID, IP, credential type | minimum |
| Directory audit | role assignment, MFA method registration/removal, app consent, app credential added, CA policy change, user create/delete, password reset, federation/domain changes | minimum, never filter |
| Risk detections / risky users | risk type, level, state | recommended |
| Provisioning logs | SCIM changes | recommended |

ATT&CK: T1078.004, T1556.006 (MFA modification), T1098.001 (additional cloud credentials), T1528, T1621, T1484.002 (domain/tenant trust modification).

## 7. Cloud control plane

| Provider | Minimum | Recommended | Notes |
|---|---|---|---|
| AWS | CloudTrail management events, organization trail, all regions, log file validation on; GuardDuty findings | S3 data events for sensitive buckets, Lambda data events, VPC Flow Logs, Route 53 Resolver query logs, Config | Alert on `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` |
| Azure | Activity Log (all subscriptions), Entra sign-in + audit, Defender for Cloud alerts | Key Vault `AuditEvent`, Storage diagnostic logs for sensitive accounts, NSG/VNet flow logs | Alert on diagnostic setting deletion |
| GCP | Admin Activity audit (always on), System Event, Policy Denied; SCC findings | Data Access audit logs for sensitive services (off by default; costly), VPC Flow Logs | Alert on sink/log bucket changes |
| Kubernetes | API server audit (Metadata level for all, RequestResponse for secrets/RBAC/exec) | Runtime sensor | Alert on audit policy change |

## 8. EDR / XDR

| Data | Minimum | Notes |
|---|---|---|
| Alerts / detections | all severities, with process, file, user, host, action taken | minimum |
| Process telemetry | process start with cmdline, parent, hashes, signer, user | minimum when SIEM-side hunting is required (often expensive: consider querying EDR in place) |
| Network, DNS, file, registry, module, script/AMSI telemetry | per hunting needs | recommended |
| Sensor health | last seen, version, tamper protection state, policy, uninstall/stop events | minimum, never filter |
| Response actions audit | isolate, kill, quarantine, live response commands, by whom | minimum |

## 9. DNS

| Source | Minimum fields |
|---|---|
| Internal resolvers (Windows DNS analytical/debug log, BIND/Unbound query log, cloud resolver logs, Zeek `dns.log`, secure DNS service) | time, client IP, query name, query type, response code (NOERROR/NXDOMAIN/SERVFAIL), answers, TTL, resolver, protocol (UDP/TCP/DoH/DoT) |
| Protective DNS / DNS firewall | above + policy action, category, blocked/sinkholed |
Minimum: **client-side attribution** (the original client IP, not the forwarder IP). Without it DNS detections
lead nowhere. Also block/alert on direct outbound 53/853 and known DoH endpoints from clients (bypass).
Filter candidates: high-frequency internal zone lookups (e.g. AD SRV records from DCs), with summarized counts.
OCSF: DNS Activity (4003) `query.hostname`, `query.type`, `rcode`, `answers[].rdata`. ECS: `dns.question.name`,
`dns.question.type`, `dns.response_code`, `dns.answers.data`.

## 10. Email security

| Log | Minimum content | Tier |
|---|---|---|
| Message trace / delivery | message ID, time, direction, sender (envelope + header From), recipients, subject, sender IP, size, delivery action/location | minimum |
| Authentication results | SPF, DKIM, DMARC results and alignment | minimum |
| Threat verdicts | spam/phish/malware verdict, detection tech, URL list, attachment names + SHA256 | minimum |
| Post-delivery actions | auto-purge (ZAP-like), admin remediation, user-reported | minimum |
| URL click events | user, URL, time, verdict, allowed/blocked | minimum |
| Mailbox / admin audit | inbox rule creation (`New-InboxRule`, `Set-InboxRule`), forwarding changes, delegate grants, mailbox access by non-owner, `MailItemsAccessed` where available | minimum, never filter |
ATT&CK: T1566, T1114.003 (email forwarding rule), T1564.008 (email hiding rules).

---

## Volume rules of thumb (order of magnitude only — measure in a pilot)
| Source | Typical range |
|---|---|
| Windows workstation, tuned Security + PowerShell | tens of MB per host per day |
| Domain controller | hundreds of MB to several GB per day (scales with users/auth volume) |
| Sysmon with a tuned community config | tens of MB per endpoint per day; 2–5× more with broad EID 3/7/11 |
| Linux server with execve auditing | tens to hundreds of MB per day (build/CI hosts much higher) |
| Firewall traffic logs | ~0.5–1 KB per session; perimeter devices often the largest single source |
| DNS query logs | ~0.2–0.5 KB per query; tens to hundreds of queries per endpoint per hour |
| Proxy | ~0.5–1.5 KB per transaction |
| IdP sign-ins | ~1–4 KB per event; non-interactive sign-ins often 5–20× interactive |
| Cloud audit | highly variable; data events can exceed management events by orders of magnitude |

Formula: `GB/day = EPS_avg × 86,400 × avg_event_bytes / 1e9`. Size for peak (month-end, patch day): × 1.5–2.
