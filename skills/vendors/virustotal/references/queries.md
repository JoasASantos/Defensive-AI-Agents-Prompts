# VirusTotal Intelligence search cookbook

VT Intelligence uses `modifier:value` terms, implicitly ANDed; `OR`, `NOT`/`-` and parentheses are supported.
Numeric modifiers take `+` / `-` suffixes (`p:5+` = 5 or more positives; `fs:7d-` = first seen within 7 days).
`entity:file|url|domain|ip|collection` selects the corpus. Check modifier names against
https://virustotal.readme.io/docs/search-modifiers-full-list before production use.

Requires premium privileges (`/intelligence/search`, GTI `search_iocs`). Every search consumes quota.
Run with MCP `search_iocs` or `scripts/virustotal_api.py search '<query>'`.

| # | Question | Query |
|---|---|---|
| 1 | Fresh detected samples contacting a domain | `entity:file contacted_domain:evil.example p:3+` (or relationship pivot, see below) |
| 2 | Samples downloaded from a URL seen in proxy logs | `entity:file itw:"evil.example/payload"` |
| 3 | Same family, last 7 days, signed | `entity:file engines:qakbot fs:7d- tag:signed` |
| 4 | Lookalike domains of our brand registered recently | `entity:domain domain:*examp1e* creation_date:30d+` (TODO-verify relative-date direction for `creation_date`) |
| 5 | Newly registered domains serving detected files | `entity:domain creation_date:7d+ communicating_files_max_detections:5+` |
| 6 | IPs in an ASN with many detected communicating files | `entity:ip asn:14061 communicating_files_max_detections:10+` |
| 7 | Phishing kits / URLs abusing our login page title | `entity:url title:"Example Corp Sign In" p:1+` |
| 8 | Documents with macros that spawn PowerShell (behaviour) | `entity:file type:docx behaviour_processes:powershell.exe p:1+` |
| 9 | Samples with a specific mutex from an EDR alert | `entity:file behaviour:"Global\\MyMutex123"` |
| 10 | Files with the same imphash as the alert sample | `entity:file imphash:<imphash>` |
| 11 | Files whose content contains a string (VTGrep, licence) | `entity:file content:"strange_c2_path.php"` |
| 12 | Similar files (fuzzy, throttled ~15/min) | `entity:file similar-to:<sha256>` or `ssdeep:"<ssdeep>"` |
| 13 | Signed by a stolen / suspicious certificate | `entity:file signature:"Signer Name Ltd" p:3+` |
| 14 | GTI collections about a family or actor | `entity:collection name:"APT29"` (use `search_threat_actors` in MCP) |

## Relationship pivots (no Intelligence licence needed for many)
| From | Relationship | Script |
|---|---|---|
| sha256 | `contacted_domains`, `contacted_ips`, `contacted_urls`, `dropped_files`, `execution_parents`, `itw_urls` | `related file <sha256> <rel>` |
| domain | `resolutions`, `communicating_files`, `downloaded_files`, `subdomains`, `urls` | `related domain <d> <rel>` |
| ip | `resolutions`, `communicating_files`, `downloaded_files`, `urls` | `related ip <ip> <rel>` |

## Livehunt / IoC Stream filters (`ioc-stream --filter`)
`date:2026-12-19+` (since), `origin:hunting`, `entity_type:file`, `source_type:hunting_ruleset`,
`notification_tag:<ruleset or rule name>` (filter names TODO-verify on the `ioc_stream` reference page).

## Bring results back to your telemetry
Export hashes/domains from the pivot and search them in your SIEM dialect, e.g. KQL:
```kql
let vt = dynamic(["evil.example","bad.example"]);
DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteUrl has_any (vt)
| summarize first=min(Timestamp), last=max(Timestamp), hosts=dcount(DeviceName) by RemoteUrl, InitiatingProcessFileName
```
