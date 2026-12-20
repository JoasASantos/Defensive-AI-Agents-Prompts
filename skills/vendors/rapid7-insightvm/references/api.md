# Rapid7 InsightVM API reference

Checked: 2026-12. Sources (OpenAPI specs published by Rapid7):
- Cloud Integrations API v4: https://help.rapid7.com/insightvm/en-us/api/integrations.html
  (spec `https://help.rapid7.com/insightvm/en-us/api/insightvm-api-v4.json`)
- Security Console API v3: https://help.rapid7.com/insightvm/en-us/api/index.html
  (spec `https://help.rapid7.com/insightvm/en-us/api/api-v3.json`)
- Bulk Export GraphQL API: https://docs.rapid7.com/insightvm/bulk-export-api/

## Auth
| API | Auth |
|---|---|
| v4 cloud | Header `X-Api-Key: ${RAPID7_API_KEY}` (Insight Platform user or organization key) |
| Bulk Export | Header `X-Api-Key`, endpoint `https://<region>.api.insight.rapid7.com/export/graphql` |
| v3 console | HTTP Basic (`${INSIGHTVM_CONSOLE_USER}:${INSIGHTVM_CONSOLE_PASSWORD}`) |

## Base URLs
- v4: `https://{region}.api.insight.rapid7.com/vm/v4/` with region `us`, `us2`, `us3`, `eu`, `ca`, `au`, `ap`
  (Japan), `aps2` (India), `me1` (Middle East).
- v3: `https://<console-host>:3780/api/3/` (default port 3780; yours may differ).

## Read endpoints (confirmed in the specs)
### v4 cloud
| Use case | Method + path | Notes |
|---|---|---|
| Search assets (+ their vulnerability findings) | `POST /vm/v4/integration/assets` | Query: `cursor`, `size`, `page`, `sort`, `currentTime`, `comparisonTime`, `includeSame`, `includeUniqueIdentifiers`. Body `{"asset": "<criteria>", "vulnerability": "<criteria>"}` |
| Get asset | `GET /vm/v4/integration/assets/{id}` | |
| Search vulnerabilities (definitions) | `POST /vm/v4/integration/vulnerabilities` | Body `{"vulnerability": "modified > 2020-01-01T00:00:00Z"}` |
| Search sites | `POST /vm/v4/integration/sites` | |
| List scans / scan details | `GET /vm/v4/integration/scan`, `GET /vm/v4/integration/scan/{id}` | |
| Scan engines | `GET /vm/v4/integration/scan/engine` | |

Criteria examples from the spec: `{"asset": "last_scan_end > 2019-09-04T23:16:57.903Z", "vulnerability": "severity IN ['Critical', 'Severe']"}`,
`{"asset": "os.arch = 'x86_64' && vulnerability.risk > 0.0"}`, `{"vulnerability": "cvss_score >= 9"}`.
A `vulnerability` chunk alone filters findings inside each asset but does not reduce the asset set.

### v3 console
| Use case | Method + path |
|---|---|
| List assets | `GET /api/3/assets` (`page`, `size` ≤ 500, `sort`) |
| Search assets | `POST /api/3/assets/search` body `{"filters":[{"field":"ip-address","operator":"is","value":"10.0.0.5"}],"match":"all"}` |
| Asset details | `GET /api/3/assets/{id}` |
| Asset vulnerabilities | `GET /api/3/assets/{id}/vulnerabilities` |
| Asset software / services / users | `GET /api/3/assets/{id}/software`, `/services`, `/users` |
| Vulnerability definition | `GET /api/3/vulnerabilities/{id}` (+ `/assets`, `/exploits`, `/malware_kits`, `/solutions`, `/references`) |
| Sites, scans | `GET /api/3/sites`, `GET /api/3/scans`, `GET /api/3/scans/{id}` |
| Vulnerability exceptions | `GET /api/3/vulnerability_exceptions` |

Search filter fields include `host-name`, `ip-address`, `cve`, `risk-score`, `last-scan-date`, `operating-system`,
`software`, `site-id`, `custom-tag`, `criticality-tag`, `owner-tag`, `location-tag`, `open-ports`, `service-name`
(operators per field are in the v3 spec "Search Criteria" table).

## Write / response endpoints (gated; not in the script)
| Action | Method + path | Tier |
|---|---|---|
| Start a scan (cloud) | `POST /vm/v4/integration/scan` | treat as C |
| Stop a scan (cloud) | `POST /vm/v4/integration/scan/{id}/stop` | R* |
| Start a site scan (console) | `POST /api/3/sites/{id}/scans` | treat as C |
| Pause / stop / resume scan | `POST /api/3/scans/{id}/{status}` (`pause`, `stop`, `resume`) | R* |
| Tag an asset | `PUT /api/3/tags/{id}/assets/{assetId}` (remove: `DELETE`) | R* |
| Create / approve vulnerability exception | `POST /api/3/vulnerability_exceptions`, `POST /api/3/vulnerability_exceptions/{id}/{status}` | treat as C (risk acceptance) |
| Delete asset | `DELETE /api/3/assets/{id}` | **D** |
InsightVM has no host containment; use EDR/firewall packs for that.

## Pagination
- v4: cursor in `metadata.cursor` (also `number`, `size`, `totalPages`, `totalResources`); pass `cursor=<value>` to
  continue. Integrations report max page size 1000 (TODO-verify).
- v3: `page` (zero-based) and `size` (max 500); response `page.totalPages`, `resources`, `links`.

## Rate limits
Not documented in the specs (TODO-verify with Rapid7 support). Retry 429/5xx with backoff.

## curl examples
```bash
# v4: critical/severe findings on assets scanned since a date
curl -s -X POST "https://${RAPID7_REGION}.api.insight.rapid7.com/vm/v4/integration/assets?size=100" \
  -H "X-Api-Key: ${RAPID7_API_KEY}" -H 'Content-Type: application/json' \
  -d '{"asset":"last_scan_end > 2026-12-13T00:00:00Z","vulnerability":"severity IN ['"'"'Critical'"'"', '"'"'Severe'"'"']"}'
# v4: vulnerability definitions with CVSS >= 9
curl -s -X POST "https://${RAPID7_REGION}.api.insight.rapid7.com/vm/v4/integration/vulnerabilities?size=100" \
  -H "X-Api-Key: ${RAPID7_API_KEY}" -H 'Content-Type: application/json' -d '{"vulnerability":"cvss_score >= 9"}'
# v3 console: find an asset by IP
curl -s -u "${INSIGHTVM_CONSOLE_USER}:${INSIGHTVM_CONSOLE_PASSWORD}" -X POST \
  "${INSIGHTVM_CONSOLE_URL}/api/3/assets/search?size=50" -H 'Content-Type: application/json' \
  -d '{"filters":[{"field":"ip-address","operator":"is","value":"10.0.0.5"}],"match":"all"}'
curl -s -u "${INSIGHTVM_CONSOLE_USER}:${INSIGHTVM_CONSOLE_PASSWORD}" "${INSIGHTVM_CONSOLE_URL}/api/3/assets/42/vulnerabilities?size=500"
```
