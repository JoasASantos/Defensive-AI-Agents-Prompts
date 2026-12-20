# Coverage Scoring Model

## Normalized inventory row

| Field | Type | Example |
|---|---|---|
| `rule_id` | string | `R-102` / Sigma UUID / vendor rule GUID |
| `name` | string | `LSASS Memory Dump Via Comsvcs.dll MiniDump` |
| `source` | enum | `siem`, `edr`, `sigma`, `hunt`, `ndr`, `cloud` |
| `enabled` | bool | `true` |
| `severity` | enum | `high` |
| `techniques` | list | `["T1003.001"]` |
| `mapping_source` | enum | `author_tag`, `inferred`, `vendor` |
| `platforms` | list | `["Windows"]` |
| `log_sources` | list | `["Sysmon:1", "Security:4688"]` |
| `data_components` | list | `["Process Creation"]` |
| `fires_90d` | int | `3` |
| `last_fired` | ISO date | `2026-11-02` |
| `tested` | string | `2026-10-14 (Atomic T1003.001-2)` or `no` |
| `procedures_covered` | text | `comsvcs MiniDump via rundll32; not procdump, not custom API` |
| `opaque` | bool | `true` for vendor black-box detections |

## Technique score (0–5)

| Score | Name | Criteria |
|---|---|---|
| 0 | None | No telemetry and no detection, or telemetry not collected for in-scope platforms |
| 1 | Visible | Required telemetry collected and healthy; only hunt queries or prevention-only control |
| 2 | Detected (untested) | Enabled rule with healthy data; never validated, or noisy/auto-closed |
| 3 | Detected (narrow) | Validated rule covering one main procedure |
| 4 | Detected (broad) | Validated rules covering multiple common procedures/tools for the technique |
| 5 | Validated | Score 4 plus emulation (purple team/BAS) in last 6 months produced an alert that was triaged correctly |

Decay: drop one point if the last validation is > 12 months old or the rule was modified since.

## Typical data dependencies (examples, not exhaustive)

| Technique | Telemetry needed (OCSF-style) | Common sources |
|---|---|---|
| T1059.001 PowerShell | Process creation with command line; script block content | EDR process events, Sysmon 1, PowerShell 4104 |
| T1003.001 LSASS Memory | Process access to lsass with access mask; process creation | EDR, Sysmon 10, process creation |
| T1021.002 SMB/Admin Shares | Network logon events; share access; service creation | Security 4624 (type 3), 5140/5145, 7045 |
| T1047 WMI | Process creation (parent `wmiprvse.exe`); WMI activity logs | EDR, Sysmon 1, WMI-Activity/Operational |
| T1053.005 Scheduled Task | Task registration events; process creation of `schtasks.exe` | Security 4698, TaskScheduler/Operational 106 |
| T1078.004 Cloud Accounts | Sign-in logs with IP/ASN/device; audit logs | IdP sign-in logs, cloud audit logs |
| T1098 Account Manipulation | Directory audit (role/group changes, credential added) | IdP audit logs, AD 4728/4732/4756 |
| T1562.001 Impair Defenses | EDR tamper events; service stop; registry changes on security products | EDR health, Sysmon 13, 7036/7040 |
| T1071.001 Web Protocols | Proxy/SWG logs with URL, UA, bytes; DNS | Proxy, DNS, NDR |
| T1567 Exfil over Web Service | Proxy logs with upload bytes; CASB | Proxy/SWG, CASB, DLP |
| T1486 Data Encrypted for Impact | File modification rate; process creating many renamed files | EDR file events |
| T1190 Exploit Public-Facing App | WAF events, web server logs, child processes of web servers | WAF, web logs, EDR on web hosts |

ATT&CK models telemetry via data components (and, in recent versions, detection strategies/analytics). Use
whichever structure your pinned ATT&CK version provides, and keep your own mapping to concrete log sources.

## Relevance weighting

| Actor weight | Criteria |
|---|---|
| 3 | PIR-priority actor: targets our sector AND geography, activity in last 12 months, cited source |
| 2 | Targets our sector or geography; or opportunistic actor with broad reach (major ransomware ecosystems) |
| 1 | Background: commodity techniques seen across many actors |

`relevance(technique) = Σ actor_weight` for actors with a cited use of the technique (+ prevalence bonus of 1–3
from a cited annual prevalence report if used). Store `source` and `as_of` for each link.

## Gap classes and fix owners

| Gap class | Typical owner | Fix |
|---|---|---|
| data_source | Platform/logging engineering | Onboard source, enable audit policy, extend EDR event types, raise retention |
| logic | Detection engineering | New rule (`sigma-rule-author`), hunt (`hypothesis-hunt`) |
| validation | Purple team | Emulation test, then `detection-rule-review` |
| health | SIEM ops | Fix parser/field mapping, re-enable rule, tune noise (`detection-tuning`) |

## D3FEND pointers (verify exact IDs on d3fend.mitre.org before citing)

| Gap area | D3FEND countermeasure families to consider |
|---|---|
| Credential dumping | Credential Hardening, Process Spawn/Access analysis |
| Lateral movement | Network Isolation / segmentation, Authentication event analysis |
| C2 over web | Network Traffic Analysis, DNS analysis, outbound filtering |
| Persistence | Platform Hardening, System configuration monitoring |
| Exfiltration | Network traffic filtering/analysis, data-flow monitoring |
| Initial access via email | Message analysis, sender reputation, URL analysis |
