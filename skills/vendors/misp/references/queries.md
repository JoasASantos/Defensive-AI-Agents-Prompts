# MISP restSearch cookbook

MISP "queries" are JSON filter bodies sent to `POST /attributes/restSearch` (IOC level) or
`POST /events/restSearch` (event level). Common filters: `value`, `type`, `category`, `tags` (list; prefix `!` to
exclude), `to_ids`, `last` (published within, e.g. `7d`), `timestamp`, `publish_timestamp`, `date_from`/`date_to`
(`from`/`to` in some versions), `eventid`, `org`, `enforceWarninglist`, `includeEventTags`, `includeSightings`,
`includeCorrelations`, `limit`, `page`, `returnFormat` (`json`, `csv`, `text`, `stix2`, `suricata`, `snort`, `rpz` …).
Check the exact names in your version's OpenAPI (`/api/openapi` or https://www.misp-project.org/openapi/).

| # | Question | Endpoint | Body |
|---|---|---|---|
| 1 | Is this value in MISP? | attributes | `{"value": "evil.example", "includeEventTags": true, "includeSightings": true}` |
| 2 | Wildcard on a domain family | attributes | `{"value": "%.evil.example", "type": ["domain","hostname"]}` |
| 3 | Detection-grade IOCs from the last 7 days | attributes | `{"to_ids": 1, "last": "7d", "enforceWarninglist": true, "limit": 5000, "page": 1}` |
| 4 | SHA256 hashes for an EDR sweep | attributes | `{"type": "sha256", "to_ids": 1, "last": "30d", "returnFormat": "text"}` |
| 5 | Network IOCs as Suricata rules (review before deploy) | attributes | `{"type": ["ip-dst","domain","url"], "to_ids": 1, "last": "7d", "returnFormat": "suricata"}` |
| 6 | Events tagged for an actor | events | `{"tags": ["misp-galaxy:threat-actor=\"APT29\""], "limit": 20}` |
| 7 | TLP:CLEAR/GREEN events only (shareable) | events | `{"tags": ["tlp:clear","tlp:green","tlp:white"], "last": "30d"}` |
| 8 | Exclude low-confidence feeds | attributes | `{"value": "1.2.3.4", "tags": ["!false-positive:risk=\"high\""]}` |
| 9 | Events about a CVE | attributes | `{"type": "vulnerability", "value": "CVE-2024-3400"}` |
| 10 | Phishing sender addresses this month | attributes | `{"type": ["email-src","email"], "category": "Payload delivery", "last": "30d"}` |
| 11 | Everything an org published this week | events | `{"org": "CIRCL", "publish_timestamp": "7d", "metadata": true}` |
| 12 | Attributes with recent sightings | attributes | `{"last": "30d", "includeSightings": true, "to_ids": 1}` then filter client-side on `Sighting` |
| 13 | Warninglist check (FP filter) | `POST /warninglists/checkValue` | `["8.8.8.8", "evil.example"]` |

Then hunt the exported values with your SIEM dialect, for example SPL:
```spl
| inputlookup misp_iocs.csv | rename value AS dest_domain
| join type=inner dest_domain [ search index=proxy earliest=-7d | fields _time src_ip user dest_domain url ]
```
