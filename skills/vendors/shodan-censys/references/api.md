# Shodan + Censys API reference (blue-team subset)

Checked: 2026-12. Sources:
- Shodan REST API: https://developer.shodan.io/api
- Censys Platform API: https://docs.censys.com/reference/get-started and per-endpoint pages listed in https://docs.censys.com/llms.txt

Only endpoints confirmed in those docs are listed. Everything else: `TODO-verify`.

## Shodan

**Base URL:** `https://api.shodan.io` · **Auth:** query parameter `key=$SHODAN_API_KEY` (no header auth documented).
Errors: non-200 with a JSON `error` message.

### Read endpoints (tier R / E)
| Use | Method + path | Params | Credits |
|---|---|---|---|
| Host details (services, banners, vulns) | `GET /shodan/host/{ip}` | `history` (bool), `minify` (bool) | none |
| Search | `GET /shodan/host/search` | `query`, `facets`, `page` (100 results/page), `minify`, `fields` | 1 query credit if the query has a filter or page > 1 |
| Count + facets (scoping) | `GET /shodan/host/count` | `query`, `facets` | none |
| List search facets | `GET /shodan/host/search/facets` | none | none |
| Passive DNS for a domain | `GET /dns/domain/{domain}` | `history`, `type` (A, AAAA, CNAME, NS, SOA, MX, TXT), `page` | 1 query credit |
| Resolve hostnames | `GET /dns/resolve` | `hostnames` (comma-separated) | none |
| Reverse DNS | `GET /dns/reverse` | `ips` (comma-separated) | none |
| Plan / remaining credits | `GET /api-info` | none | none |
| Account | `GET /account/profile` | none | none |
| List network alerts | `GET /shodan/alert/info`, `GET /shodan/alert/{id}/info` | none | none |

### State-changing endpoints (human only; not in the script)
| Action | Method + path | Why gated |
|---|---|---|
| On-demand scan | `POST /shodan/scan` (`ips`) | Sends scan traffic to the target, spends scan credits (paid plans). Treat as tier **C**. |
| Create / delete network alert | `POST /shodan/alert`, `DELETE /shodan/alert/{id}` | Changes monitoring config |
| Notifiers | `POST /notifier`, `PUT/DELETE /notifier/{id}` | Changes alert routing |

### Pagination and limits
- `page=1..n`, 100 results per page. Stop when a page returns fewer than 100 matches or `total` is reached.
- Rate limit: not stated on the API page (TODO-verify for your plan). The script spaces requests by 1 s and backs off on HTTP 429.
- Check remaining credits with `/api-info` before large searches.

### curl
```bash
curl -s "https://api.shodan.io/shodan/host/203.0.113.10?key=${SHODAN_API_KEY}"
curl -s "https://api.shodan.io/shodan/host/count?key=${SHODAN_API_KEY}&query=net:203.0.113.0/24&facets=port,product"
curl -s "https://api.shodan.io/dns/domain/example.com?key=${SHODAN_API_KEY}"
```
Note: the key travels in the URL. Do not log full URLs; the script redacts it in errors.

## Censys Platform API (v3)

**Base URL:** `https://api.platform.censys.io` · **Auth:** `Authorization: Bearer $CENSYS_PAT` (Personal Access Token;
the user needs the **API Access** role). Organization: header `X-Organization-ID: $CENSYS_ORG_ID` or query parameter
`organization_id` (query wins). Without it, requests use the user's free wallet.
Optional `Accept: application/vnd.censys.api.v3.host.v1+json` to pin a schema version; omitted = latest.
Responses are wrapped: `{"result": {...}}`.

### Read endpoints (tier R / E)
| Use | Method + path | Notes |
|---|---|---|
| Get a host | `GET /v3/global/asset/host/{ip}` | `fields`, `exclude_fields`; `at_time` (TODO-verify) |
| Get multiple hosts | `POST /v3/global/asset/host` | up to 100 hosts per call (body schema: see doc page `v3-globaldata-asset-host-list-post`) |
| Host enrichment (SOC, high volume) | `GET /v3/global/asset/enrichment/host/{host_ip}` | location, ASN, labels, reputation; exempt from concurrency limit |
| Host event history | `GET /v3/global/asset/host/{host_id}/timeline` | time-window params: TODO-verify |
| Get a web property | `GET /v3/global/asset/webproperty/{webproperty_id}` | id = `hostname:port`, URL-encode the colon |
| Get a certificate | `GET /v3/global/asset/certificate/{certificate_id}` | id = SHA-256 fingerprint |
| Search (CenQL) | `POST /v3/global/search/query` | body: `query` (required), `fields`, `page_size` (default and max 100), `page_token` |
| Aggregate | `POST /v3/global/search/aggregate` | body: `query`, `field`, `number_of_buckets`, `filter_by_query`, `count_by_level` |
| DNS names that resolved to an IP | `GET /v3/global/dns/resolutions/ip/{ip}/bounds` | `record_types` (A, AAAA) |
| DNS records for a name | `GET /v3/global/dns/resolutions/{name}/bounds` | A, AAAA, MX, NS, SOA, TXT |

Search response: `result.hits[]`, `result.total_hits`, `result.next_page_token`, `result.previous_page_token`.

### State-changing endpoints (human only; not in the script)
| Action | Method + path | Why gated |
|---|---|---|
| Live Rescan | `POST /v3/global/scans/rescan` | Sends traffic to the target |
| Collections create/update/delete | `/v3/collections/...` (paths: TODO-verify) | Changes shared monitoring state |

### Pagination and limits
- Cursor: pass `page_token` = previous `next_page_token`; stop when it is empty.
- Concurrency per organization (all PATs share it): Free 1, Starter 1, Search/Core 25 → HTTP **429** when exceeded.
- 25 requests/s per client IP, burst 125 (leaky bucket) → HTTP **503** when exceeded.
- Searches and lookups consume credits from the org wallet (pricing per plan; TODO-verify costs).

### curl
```bash
curl -s -H "Authorization: Bearer ${CENSYS_PAT}" -H "X-Organization-ID: ${CENSYS_ORG_ID}" \
  https://api.platform.censys.io/v3/global/asset/host/203.0.113.10

curl -s -X POST -H "Authorization: Bearer ${CENSYS_PAT}" -H "X-Organization-ID: ${CENSYS_ORG_ID}" \
  -H "Content-Type: application/json" https://api.platform.censys.io/v3/global/search/query \
  -d '{"query": "host.services.jarm.fingerprint = \"<jarm>\"", "page_size": 100}'

curl -s -X POST -H "Authorization: Bearer ${CENSYS_PAT}" -H "X-Organization-ID: ${CENSYS_ORG_ID}" \
  -H "Content-Type: application/json" https://api.platform.censys.io/v3/global/search/aggregate \
  -d '{"query": "host.autonomous_system.asn = 64500", "field": "host.services.port", "number_of_buckets": 25}'
```

## Script
`scripts/shodan_censys_api.py` implements the read endpoints above (both vendors), cursor/page pagination and
429/503 backoff. It has no state-changing subcommands by design.
