# Lateral movement: baselining and field cheat sheet

## 1. Windows logon types (4624 / 4625 `LogonType`)
| Type | Name | Lateral-movement relevance |
|---|---|---|
| 2 | Interactive | Console logon; service accounts here are suspicious |
| 3 | Network | SMB, WMI, WinRM, PsExec, DCOM, mapped drives. Main PtH carrier (NTLM) |
| 4 | Batch | Scheduled tasks running as a user |
| 5 | Service | Service started under an account; new service accounts worth reviewing |
| 7 | Unlock | Also RDP reconnect in some builds |
| 8 | NetworkCleartext | IIS basic auth, PowerShell with CredSSP in some cases; cleartext creds on wire |
| 9 | NewCredentials | `runas /netonly`, `sekurlsa::pth`, overpass-the-hash; `LogonProcessName=seclogo`; appears on the **source** |
| 10 | RemoteInteractive | RDP / Terminal Services |
| 11 | CachedInteractive | Offline domain logon (laptops) |

## 2. Key events and fields
| Event | Where | Fields to use |
|---|---|---|
| 4624 / 4625 | Destination | `TargetUserName`, `TargetDomainName`, `TargetLogonId`, `LogonType`, `IpAddress`, `WorkstationName`, `AuthenticationPackageName`, `LmPackageName`, `KeyLength`, `LogonProcessName`, `ElevatedToken` |
| 4648 | Source | `SubjectUserName` (who), `TargetUserName` (creds used), `TargetServerName`, `ProcessName` |
| 4672 | Destination | Special privileges assigned to new logon (admin-equivalent) |
| 4768 / 4769 / 4771 | DC | `TargetUserName`, `ServiceName`, `TicketEncryptionType` (0x17 RC4, 0x11/0x12 AES), `IpAddress`, `Status` |
| 4776 | DC / member | NTLM credential validation; `Workstation` field = claimed source name |
| 7045 | Destination (System) | `ServiceName`, `ImagePath`, `ServiceType`, `StartType`, `AccountName` |
| 4697 | Destination (Security) | Same as 7045 plus `SubjectUserName`; requires "Audit Security System Extension" |
| 4698 / 4702 | Destination | `TaskName`, `TaskContent` (XML: `Command`, `Arguments`, `UserId`) |
| 5140 / 5145 | Destination | `ShareName` (`\\*\ADMIN$`, `\\*\C$`, `\\*\IPC$`), `RelativeTargetName` (pipe or file), `IpAddress` |
| 1149 | RemoteConnectionManager | RDP network auth success (user, source IP) before 4624 |
| 21 / 22 / 25 | LocalSessionManager | RDP session logon / shell start / reconnect |
| 91 / 6 | WinRM Operational | Inbound session creation / outbound connection |
| Sysmon 1 / 3 / 10 | Any | Process create (parent/child), network connect, process access (`lsass.exe`, `GrantedAccess`) |

Named pipes of interest in 5145 `RelativeTargetName`: `svcctl` (service control), `atsvc` (task scheduler),
`winreg`, `samr`, `lsarpc`, `PSEXESVC`, `RemCom_communicaton`, `paexec*`, `csexec*`.

## 3. Deriving admin infrastructure (when no list is provided)
Compute over the baseline window (default 30 d), per source host:
- `dst_count` = distinct destinations reached with logon types 3/10 or WinRM/SSH.
- `acct_count` = distinct accounts used from that source.
- `active_days` = days with at least one outbound auth.

Candidate management source if **all**: `dst_count ≥ 20`, `acct_count ≤ 3`, `active_days ≥ 0.6 × window_days`,
and host role is server or named like a jump host/PAW. Present candidates to the analyst; never trust a derived
source silently: an attacker who has owned a workstation for 30 days can look like a management host.

Red flags that disqualify a candidate: it is a user workstation by CMDB/EDR; its accounts include a human user
logging on interactively to the internet; first outbound auth appeared recently (< 14 d); its `dst_count`
spiked > 3× its own previous 30 d.

## 4. Edge novelty
Edge key: `(src_host, dst_host, account, method)`. Variants:
- **Strict new edge**: key unseen in baseline. Highest signal, noisier in large estates.
- **New account for pair**: `src→dst` seen, account new. Good for credential-reuse discovery.
- **New destination for account**: account seen, `dst` new for it. Good for privileged account hunts.
- **First-time method**: account normally uses RDP to dst, now uses WMI/SMB service. Strong if execution follows.

Resolve `src_ip` to host at event time (DHCP leases, EDR network interfaces). Edges keyed only on IP produce
false "new" edges whenever DHCP churns; VPN pools and VDI make this worse: treat VPN/VDI pools as a source class.

## 5. Peer-group baselines
For workstations, compare to department peers (from `user.lookup`): a finance laptop running WinRM to servers
is rare in its peer group even if the estate has many WinRM users. Rarity < 1% of peers = +1 to the score.

## 6. Recurring hunt storage
Persist per run: `edge_key, first_seen, last_seen, count, last_score, disposition`. Re-score when: account
privilege changes, host criticality changes, disposition was `undetermined`. Expire edges unseen for 90 d so
they become "new" again.
