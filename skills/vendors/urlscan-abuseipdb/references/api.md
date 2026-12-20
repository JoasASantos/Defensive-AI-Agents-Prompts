# Free OSINT intel APIs: reference (blue-team subset)

Checked 2026-12. Only endpoints confirmed in the official docs are listed.
- urlscan.io: https://docs.urlscan.io/apis/urlscan-openapi (OpenAPI bundle: https://docs.urlscan.io/_bundle/apis/urlscan-openapi.yaml), rate limits https://docs.urlscan.io/pages/api-rate-limits
- AbuseIPDB APIv2: https://docs.abuseipdb.com/
- URLhaus: https://urlhaus-api.abuse.ch/ · MalwareBazaar: https://bazaar.abuse.ch/api/ · ThreatFox: https://threatfox.abuse.ch/api/

## urlscan.io
**Base:** `https://urlscan.io` · **Auth:** header `API-Key: $URLSCAN_API_KEY` (OpenAPI security scheme name `api-key`, header names are case-insensitive).

| Use | Method + path | Notes | Tier |
|---|---|---|---|
| Quotas | `GET /api/v1/quotas` | remaining per action/window | R |
| Search historical scans | `GET /api/v1/search?q=&size=&search_after=&datasource=` | ES query string; `size` ≤ 10000; `total` capped at 10,000 | E |
| Get result | `GET /api/v1/result/{uuid}/` | **404 until the scan finishes**; wait ≥10 s then poll every 2 s | R |
| Screenshot | `GET /screenshots/{uuid}.png` | after finish | R |
| DOM snapshot | `GET /dom/{uuid}/` | after finish | R |
| Submit scan | `POST /api/v1/scan` JSON `{"url", "visibility": "public|unlisted|private", "country", "tags"[≤10], "referer", "customagent"}` | default visibility is `public` unless the account default is changed | E (ask first for non-public URLs) |
| Change visibility (Pro) | `PUT/DELETE /api/v1/result/{uuid}/visibility/` | | human only |
| Similar scans (Pro) | `GET /api/v1/pro/result/{uuid}/similar/` | structure search | E |

**Pagination:** pass the `sort` array of the last (oldest) hit, comma-joined, as `search_after`; stop when a page returns
fewer than `size` results. Do **not** rely on `has_more` (false for any set under 10,000).
**Rate limits:** fixed windows per minute/hour/day per action; HTTP 429 when exceeded; `X-Rate-Limit-Remaining`,
`X-Rate-Limit-Reset-After` headers; only HTTP 200 counts against quota.

```bash
curl -s -H "API-Key: ${URLSCAN_API_KEY}" "https://urlscan.io/api/v1/search?q=page.domain:bad.example&size=100"
curl -s -H "API-Key: ${URLSCAN_API_KEY}" -H "Content-Type: application/json" -X POST https://urlscan.io/api/v1/scan \
  -d '{"url":"https://bad.example/login","visibility":"private","tags":["soc-triage"]}'
curl -s -H "API-Key: ${URLSCAN_API_KEY}" https://urlscan.io/api/v1/result/<uuid>/
```

## AbuseIPDB APIv2
**Base:** `https://api.abuseipdb.com/api/v2` · **Auth:** header `Key: $ABUSEIPDB_API_KEY`, plus `Accept: application/json`.

| Use | Method + path | Params | Tier |
|---|---|---|---|
| Check an IP | `GET /check` | `ipAddress` (req), `maxAgeInDays` 1–365 (default 30), `verbose` | E |
| Reports for an IP | `GET /reports` | `ipAddress`, `maxAgeInDays`, `page`, `perPage` 1–100 | E |
| Check a CIDR | `GET /check-block` | `network` (req), `maxAgeInDays` | E |
| Blacklist | `GET /blacklist` | `confidenceMinimum` (25–100, subscribers), `limit`, `plaintext`, `onlyCountries`, `exceptCountries`, `ipVersion` | R |
| Report an IP | `POST /report` | `ip`, `categories`, `comment` (≤1024), `timestamp` | **human only** (publishes data) |
| Bulk report | `POST /bulk-report` | CSV upload | **human only** |
| Clear your reports | `DELETE /clear-address` | `ipAddress` | **human only** |

**Free-tier daily limits:** check 1,000 · reports 100 · blacklist 5 · check-block 100 · report 1,000 · bulk-report 5 · clear-address 5.
Reset at midnight UTC. Headers `X-RateLimit-Limit/Remaining/Reset`; HTTP 429 with `Retry-After` (seconds).
**Pagination (`/reports`):** `page` + `perPage`; response carries `data.lastPage` / `data.nextPageUrl` (TODO-verify exact names; the script stops when a page is short).

```bash
curl -sG https://api.abuseipdb.com/api/v2/check -H "Key: ${ABUSEIPDB_API_KEY}" -H "Accept: application/json" \
  --data-urlencode "ipAddress=203.0.113.10" -d maxAgeInDays=90 -d verbose
```

## abuse.ch (all require header `Auth-Key: $ABUSECH_AUTH_KEY`)
### URLhaus: `https://urlhaus-api.abuse.ch/v1/` (POST form-encoded unless noted)
| Use | Endpoint | Params |
|---|---|---|
| URL lookup | `POST /url/` | `url` |
| Host lookup | `POST /host/` | `host` (domain or IP) |
| Payload lookup | `POST /payload/` | `md5_hash` or `sha256_hash` |
| Tag / signature | `POST /tag/`, `POST /signature/` | `tag`, `signature` |
| Recent URLs / payloads | `GET /urls/recent/[limit/<n>/]`, `GET /payloads/recent/[limit/<n>/]` | max 1000 (path format of `limit`: TODO-verify) |
| Download sample | `GET /download/<sha256>` | **deny for agents** (unprotected ZIP of live malware) |

### MalwareBazaar: `https://mb-api.abuse.ch/api/v1/` (POST form-encoded)
| Use | `query=` | Params |
|---|---|---|
| Sample by hash | `get_info` | `hash` (md5/sha1/sha256) |
| By tag / signature | `get_taginfo`, `get_siginfo` | `tag` / `signature`, `limit` |
| By file type, imphash, TLSH, YARA, ClamAV | `get_file_type`, `get_imphash`, `get_tlsh`, `get_yarainfo`, `get_clamavinfo` | value param + `limit` (param names per doc page) |
| Recent samples | `get_recent` | `selector=time` (last 60 min) or `selector=100` |
| Download sample | `get_file` | **deny for agents** |
| Upload sample | multipart `file` + `json_data` | **human only** |

### ThreatFox: `https://threatfox-api.abuse.ch/api/v1/` (POST JSON)
| Use | `query` | Fields |
|---|---|---|
| Recent IOCs | `get_iocs` | `days` 1–7 |
| Search IOC | `search_ioc` | `search_term`, `exact_match` (bool) |
| Search by hash | `search_hash` | `hash` (md5/sha256) |
| IOC by id | `ioc` | `id` |
| Family / tag | `malwareinfo`, `taginfo` | `malware` / `tag`, `limit` ≤1000 |
| Reference lists | `malware_list`, `types`, `tag_list`, `get_label` | |
| Submit / delete IOC | `submit_ioc`, `delete_ioc` | **human only** |

Limits: fair use; no numeric limits published on these pages (TODO-verify). IOCs older than 6 months are not returned.

```bash
curl -s -H "Auth-Key: ${ABUSECH_AUTH_KEY}" -d "host=bad.example" https://urlhaus-api.abuse.ch/v1/host/
curl -s -H "Auth-Key: ${ABUSECH_AUTH_KEY}" -d "query=get_info&hash=<sha256>" https://mb-api.abuse.ch/api/v1/
curl -s -H "Auth-Key: ${ABUSECH_AUTH_KEY}" -H "Content-Type: application/json" \
  -d '{"query":"search_ioc","search_term":"bad.example"}' https://threatfox-api.abuse.ch/api/v1/
```

## Script
`scripts/urlscan_abuseipdb_api.py` covers the read endpoints above, cursor pagination for urlscan, page pagination for
AbuseIPDB reports, 429 backoff, and one gated action (`urlscan-submit`, requires `--execute` and `--confirm <url>`;
visibility defaults to `private`). It has no reporting, submission, deletion or download commands.
