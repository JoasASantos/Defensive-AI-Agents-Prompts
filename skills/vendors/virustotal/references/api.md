# VirusTotal API v3 reference (for the agent)

Docs: https://virustotal.readme.io/reference/overview (index https://virustotal.readme.io/llms.txt),
authentication https://virustotal.readme.io/reference/authentication, errors https://virustotal.readme.io/reference/errors,
public vs private https://virustotal.readme.io/docs/difference-public-private, VTAI https://virustotal.readme.io/docs/vtai-overview.
Checked 2026-12. Google Threat Intelligence uses the same API v3 and key.

## Auth
- Header **`x-apikey: $VT_API_KEY`** on every request. The key carries all of its user's privileges (no scopes);
  use a dedicated service account / user for the agent.
- Base URL: `https://www.virustotal.com/api/v3` (single global endpoint).
- **VTAI** (agent front door, no VT key): `https://ai.virustotal.com/api/v3/...` with `Authorization: Bearer <VTAI token>`;
  check auth with `GET /api/v3/agents/me/access` (no query cost). VTAI does not inherit VT account privileges.

## Read endpoints (confirmed)
| Use case | Method + path | Doc page |
|---|---|---|
| File report (MD5/SHA-1/SHA-256) | `GET /files/{id}` | `file-info` |
| File relationships | `GET /files/{id}/{relationship}` (`limit`, `cursor`); descriptors only: `/files/{id}/relationships/{relationship}` | `files-relationships`, `files-relationships-ids` |
| Sandbox behaviour summary | `GET /files/{id}/behaviour_summary` | `file-all-behaviours-summary` |
| ATT&CK techniques for a file | `GET /files/{id}/behaviour_mitre_trees` | "Get a summary of all MITRE ATT&CK techniques observed in a file" |
| URL report | `GET /urls/{id}` (`id` = unpadded base64url of the URL, or SHA-256 of the canonical URL) | `url-info` |
| URL relationships | `GET /urls/{id}/{relationship}` | `urls-relationships` |
| Domain report | `GET /domains/{domain}` | `domain-info` |
| Domain relationships | `GET /domains/{domain}/{relationship}` | `domains-relationships` |
| IP report | `GET /ip_addresses/{ip}` | `ip-info` |
| IP relationships | `GET /ip_addresses/{ip}/{relationship}` | `ip-relationships` |
| Analysis status (after a submission) | `GET /analyses/{id}` | `analysis` |
| Collection (GTI actor/campaign/report/IOC set) | `GET /collections/{id}` | `collections-get` |
| VT Intelligence search (premium) | `GET /intelligence/search?query=…&limit=…&cursor=…&order=…&descriptors_only=…` | `intelligence-search` |
| IoC Stream (Livehunt and other notifications) | `GET /ioc_stream` (`filter`, `limit`, `cursor`, `descriptors_only`) | `get-objects-from-the-ioc-stream` |
| Livehunt rulesets (read) | `GET /intelligence/hunting_rulesets` | `list-hunting-rulesets` |

Livehunt notifications (`/intelligence/hunting_notifications`) are superseded by `/ioc_stream` per the docs.

Common relationships: files `contacted_domains`, `contacted_ips`, `contacted_urls`, `dropped_files`,
`execution_parents`, `bundled_files`, `itw_urls`, `similar_files`; domains `resolutions`, `subdomains`,
`communicating_files`, `downloaded_files`, `urls`, `siblings`; IPs `resolutions`, `communicating_files`,
`downloaded_files`, `urls`. Some require premium privileges.

## Write / sharing-sensitive endpoints (not in the script)
| Action | Method + path | Tier / policy |
|---|---|---|
| Upload a file (≤ 32 MB; larger via `GET /files/upload_url`, ≤ 650 MB) | `POST /files` | E, **ask**: shared with the community |
| Scan a URL | `POST /urls` | E, ask |
| Re-analyse file / URL / domain / IP | `POST /files/{id}/analyse`, `/urls/{id}/analyse`, `/domains/{id}/analyse`, `/ip_addresses/{id}/analyse` | E, ask |
| Comments, votes | `POST /{type}/{id}/comments`, `/votes` | deny (public attribution) |
| Livehunt ruleset create / update / delete; IoC Stream delete | `/intelligence/hunting_rulesets…`, `DELETE /ioc_stream` | deny for the agent |

VirusTotal has no containment actions. Blocking is done in EDR / firewall packs (tier C).

## Pagination
Collections and relationships return `meta.cursor` and `links.next`; pass `cursor=<value>` with the same `limit`
(maximum page size per endpoint: TODO-verify; the script uses 40). Stop when no cursor is returned.

## Quotas and rate limits
- **Public API:** 4 requests/minute plus daily/monthly caps; non-commercial use only; no behaviour data, no Intelligence search.
- **Premium / GTI:** per contract and per user/group allocation.
- Exceeded quota: **HTTP 429 `QuotaExceededError`** (minute, daily or monthly; daily resets 00:00 UTC). Back off; do
  not retry a daily quota error in a tight loop. Fuzzy-hash Intelligence searches are throttled (~15/min).
- VTAI: 60 queries per 60 s window and 1,000 per UTC day.
- 404 `NotFoundError` = the object is not in VT (a finding, not an error).

## curl examples
```bash
curl -s -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/files/<sha256>"
curl -s -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/domains/evil.example/communicating_files?limit=20"
URL_ID=$(printf '%s' 'https://evil.example/a' | base64 | tr '+/' '-_' | tr -d '=\n')
curl -s -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/urls/$URL_ID"
curl -s -G -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/intelligence/search" \
  --data-urlencode 'query=entity:domain creation_date:7d+ communicating_files_max_detections:5+' --data-urlencode 'limit=20'
```

## Script
`scripts/virustotal_api.py` (stdlib only, read-only): `file`, `files`, `url`, `domain`, `ip`, `related`,
`behaviour`, `analysis`, `collection`, `search`, `ioc-stream`. Env `VT_API_KEY` (falls back to `VT_APIKEY`, the GTI MCP
variable); optional `VT_API_BASE`.
