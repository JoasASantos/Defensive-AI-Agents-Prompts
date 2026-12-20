# Recorded Future request cookbook

RF has no query language; questions map to REST calls with `fields` and filters. All need `X-RFToken`.

| # | Question | Call |
|---|---|---|
| 1 | Risk and rules for an IP | `GET /v2/ip/ip:203.0.113.7?fields=entity,risk,aiInsights,links,intelCard,location` |
| 2 | Domain risk + related actors / malware | `GET /v2/domain/idn:evil.example?fields=entity,risk,links,intelCard` |
| 3 | Hash: malware family and ATT&CK | `GET /v2/hash/hash:<sha256>?fields=entity,risk,links,hashAlgorithm,intelCard` |
| 4 | URL (encode the whole ID) | `GET /v2/url/url%3Ahttps%3A%2F%2Fevil.example%2Fa?fields=entity,risk,aiInsights,links` |
| 5 | CVE exploitation evidence | `GET /v2/vulnerability/CVE-2024-3400?fields=entity,risk,cvss,cvssv3,nvdDescription,links` (field names: `GET /v2/vulnerability/fields`) |
| 6 | Batch triage of incident IOCs | `POST /soar/v3/enrichment` body `{"ip":[…],"domain":[…],"hash":[…],"url":[…],"vulnerability":[…]}` (≤ 1,000) |
| 7 | Batch "is it C2 / phishing / malware" verdict | `POST /soar/v3/triage/contexts/{malware|phishing|c2}` with the same body as 6 |
| 8 | New classic alerts in the last day | `GET /alert/v3?triggered=[2026-12-19,2026-12-20]&statusInPortal=New&limit=100` |
| 9 | Alerts for one rule | `GET /alert/v3?alertRule=<rule-id>&triggered=[…]` |
| 10 | Full alert with hits | `GET /alert/v3/{alert_id}` ; hits only: `GET /alert/v3/hits?ids=…` (TODO-verify param) |
| 11 | Open Playbook Alerts, newest first | `POST /playbook-alert/search` body `{"statuses":["New"],"limit":50,"order_by":"created","direction":"desc"}` |
| 12 | Domain-abuse (typosquat) alerts this week | as 11 plus `"category":["domain_abuse"]` and `"created_range":{"from":"…","until":"…"}` (categories from the Enumerations endpoint) |
| 13 | High-risk IPs to block-list candidates | `GET /v2/ip/search?riskScore=[90,99]&limit=100&fields=entity,risk` |
| 14 | Credential exposures for our domain | `POST /identity/credentials/search` body with `domains:["example.com"]` (schema TODO-verify) |
| 15 | Which watch lists exist | `POST /list/search` body `{"name":"…","type":"entity"}` |

Join RF results with your SIEM: export the high-risk values and match them in your dialect, e.g. KQL
`DeviceNetworkEvents | where RemoteIP in (dynamic([...])) | summarize by DeviceName, RemoteIP, InitiatingProcessFileName`.
