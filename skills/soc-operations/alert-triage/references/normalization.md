# Alert normalization reference

Map whatever the source alert contains to these neutral fields before triage. OCSF names are canonical in
this repository; ECS equivalents and common vendor spellings help locate the value in raw JSON.
**Vendor field names are examples only. Validate against your local schema.**

## Core fields

| Normalized | OCSF | ECS | Common vendor spellings (examples) |
|---|---|---|---|
| `alert.id` | `finding_info.uid` | `event.id` / `kibana.alert.uuid` | `AlertId`, `detection_id`, `offense_id`, `SystemAlertId` |
| `rule.name` | `finding_info.title` | `rule.name` | `AlertName`, `search_name`, `DetectName`, `signature` |
| `rule.id` | `finding_info.analytic.uid` | `rule.id` / `rule.uuid` | `AlertRuleId`, `savedsearch_name`, `pattern_id` |
| `rule.severity` | `severity` / `severity_id` | `event.severity` / `kibana.alert.severity` | `Severity`, `urgency`, `magnitude` |
| `first_seen` | `finding_info.first_seen_time` | `kibana.alert.original_time` | `StartTime`, `_time`, `FirstActivity` |
| `count` | `count` | `event.sequence` (n/a) | `event_count`, `EventCount` |
| `control_action` | `disposition` / `action` | `event.action` / `event.outcome` | `PreventionAction`, `action`, `status`, `disposition` |
| `host.name` | `device.hostname` | `host.name` | `ComputerName`, `DeviceName`, `dest`, `agent.hostname` |
| `host.ip` | `device.ip` | `host.ip` | `LocalIP`, `dest_ip` |
| `user.name` | `actor.user.name` | `user.name` | `UserName`, `AccountName`, `user`, `UserPrincipalName` |
| `user.domain` | `actor.user.domain` | `user.domain` | `AccountDomain`, `NtDomain` |
| `process.name` | `process.name` | `process.name` | `FileName`, `ImageFileName`, `process` |
| `process.cmd_line` | `process.cmd_line` | `process.command_line` | `ProcessCommandLine`, `CommandLine`, `cmdline` |
| `process.parent.name` | `process.parent_process.name` | `process.parent.name` | `InitiatingProcessFileName`, `ParentBaseFileName` |
| `file.hash.sha256` | `file.hashes[].value` | `file.hash.sha256` / `process.hash.sha256` | `SHA256`, `sha256`, `SHA256String` |
| `network.dst.ip` | `dst_endpoint.ip` | `destination.ip` | `RemoteIP`, `dest_ip`, `DestinationIp` |
| `network.dst.domain` | `dst_endpoint.domain` | `destination.domain` / `url.domain` | `RemoteUrl`, `query`, `dest_host` |
| `cloud.account` | `cloud.account.uid` | `cloud.account.id` | `recipientAccountId`, `subscriptionId`, `projectId` |
| `src.ip` (identity/cloud) | `src_endpoint.ip` | `source.ip` | `IPAddress`, `sourceIPAddress`, `client.ipAddress` |

## Control action normalization

| Raw value examples | Normalized |
|---|---|
| `blocked`, `prevented`, `quarantined`, `killed`, `Deny`, `drop`, `reset-both` | `blocked` |
| `detected`, `alert`, `audit`, `allowed` with detection, `NoAction` | `detected` |
| `allow`, `accepted`, `pass` (network) | `allowed` |
| missing / null | `unknown` (treat as `detected` for urgency) |

## Alert family heuristics

| Signal in alert | Family |
|---|---|
| Process, image, command line, parent process, file write by process | `endpoint` |
| Sign-in, MFA, token, risky user, conditional access, consent, password spray | `identity` |
| Message ID, sender, recipient, URL click from mail gateway, user-reported | `email` |
| API call name (`CreateAccessKey`, `PutBucketPolicy`, `roleAssignments/write`), resource ARN/ID | `cloud` |
| 5-tuple only, IDS signature, NDR detection, DNS anomaly | `network` |
| HTTP request, URI, matched WAF rule ID, response code | `waf` |
| Policy name, channel (USB, web upload, email), classification label | `dlp` |
| Only "indicator matched feed X" | `ioc_match` |

## Common benign patterns by family (check, do not assume)

- **Endpoint:** software updaters running from `%ProgramData%`/`%LocalAppData%` (signed, high prevalence);
  IT management agents (RMM, SCCM/Intune, Ansible) spawning `powershell.exe`/`cmd.exe`; developer tooling
  (`node`, `python`, `git`) spawning shells; vulnerability scanners. Re-verify the signer and path, because
  attackers abuse the same RMM tools (T1219).
- **Identity:** VPN or corporate egress IPs appearing as "impossible travel"; mobile carrier IP rotation;
  new device after hardware refresh; MFA prompts from a user re-authenticating in several apps.
- **Cloud:** IaC pipelines (Terraform, CloudFormation roles) making bulk changes; scheduled automation roles.
- **Network/WAF:** scanner traffic with 4xx responses only, no payload reflection; health checks.
- **DLP:** business-as-usual transfers to approved partner domains; encrypted archives sent by legal/finance
  under a documented process.
