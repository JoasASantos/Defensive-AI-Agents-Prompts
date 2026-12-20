# Tenable Vulnerability Management API reference

Checked: 2026-12. Official reference: https://developer.tenable.com/reference (Tenable VM / Tenable.io).
Only endpoints confirmed on that site are listed as confirmed; anything else is `TODO-verify`.

## Auth
- API keys of a dedicated user (one active key pair per user). Header on every request:
  `X-ApiKeys: accessKey=${TENABLE_ACCESS_KEY};secretKey=${TENABLE_SECRET_KEY}`
- Generate in **Settings > My Account > API Keys** (or by an admin for a service user). Revoking regenerates.

## Base URLs
| Environment | Base URL |
|---|---|
| Commercial | `https://cloud.tenable.com` |
| FedRAMP | `TODO-verify` (tenant-specific host) |
| MCP (official) | `https://cloud.tenable.com/mcp/` |

## Read endpoints (confirmed)
| Use case | Method + path | Doc |
|---|---|---|
| Request vulnerability export | `POST /vulns/export` | https://developer.tenable.com/reference/exports-vulns-request-export |
| Export status | `GET /vulns/export/{export_uuid}/status` | https://developer.tenable.com/reference/exports-vulns-export-status |
| Download export chunk | `GET /vulns/export/{export_uuid}/chunks/{chunk_id}` | https://developer.tenable.com/reference/exports-vulns-download-chunk |
| List assets (max 5,000) | `GET /assets` | https://developer.tenable.com/reference/assets-list-assets |
| Asset details | `GET /assets/{asset_uuid}` | https://developer.tenable.com/reference/assets-asset-info |
| Request asset export (v2) | `POST /assets/v2/export` | https://developer.tenable.com/reference/exports-assets-request-export |
| Asset export status / chunks | `TODO-verify` (sibling pages "Get assets export status", "Download assets chunk") | same section |
| Plugin details | `GET /plugins/plugin/{id}` | https://developer.tenable.com/reference/io-plugins-details |
| List scans | `GET /scans` (`folder_id`, `last_modification_date`, `started_from`, `started_to`) | https://developer.tenable.com/reference/scans-list |

### Vulnerability export body (main fields)
```json
{
  "num_assets": 500,
  "filters": {
    "severity": ["high", "critical"],
    "state": ["OPEN", "REOPENED"],
    "since": 1765000000
  }
}
```
- `num_assets`: asset IDs per chunk, 50–5000 (default 50; clamped).
- `severity`: `info|low|medium|high|critical`. `state`: `OPEN|REOPENED|FIXED` (default OPEN + REOPENED).
- `since` (Unix seconds) cannot be combined with `first_found`/`last_found`/`last_fixed`. Without a time filter only the
  last 30 days are exported.
- Status values: `QUEUED`, `PROCESSING`, `FINISHED`, `CANCELLED`, `ERROR`; ready chunks in `chunks_available`.

## Write / response endpoints (gated)
Tenable has no host containment. Its state changes are operational and must be approved:

| Action | Method + path | Tier | Doc |
|---|---|---|---|
| Launch a scan | `POST /scans/{scan_id}/launch` | treat as C (load on production) | https://developer.tenable.com/reference/scans-launch |
| Assign / remove tags | `POST /tags/assets/assignments` body `{"action":"add"|"remove","assets":[...],"tags":[...]}` | R* (affects dynamic groups, scan scope) | https://developer.tenable.com/reference/tags-assign-asset-tags |

The bundled script does **not** implement these; use the console or the MCP tools with approval.

## Pagination
- Exports: poll status, then download every chunk ID in `chunks_available`.
- `GET /assets`: single response up to 5,000 assets; use `POST /assets/v2/export` for more.

## Rate limits
- Per user, dynamic. HTTP 429 with `retry-after` header (seconds). Do not multi-thread; export endpoints are
  concurrency limited (https://developer.tenable.com/docs/rate-limiting).

## Required permissions
- Read: a user with View permission on the target assets (access groups / permissions). Exports only return visible assets.
- Scan launch: Scan Operator or above on the scan. Tagging: tag-management permission. Keep in a separate user.

## curl examples
```bash
H="X-ApiKeys: accessKey=${TENABLE_ACCESS_KEY};secretKey=${TENABLE_SECRET_KEY}"
# start an export of open critical/high findings seen in the last 7 days
SINCE=$(( $(date +%s) - 604800 ))
curl -s -X POST https://cloud.tenable.com/vulns/export -H "$H" -H 'Content-Type: application/json' \
  -d "{\"num_assets\":500,\"filters\":{\"severity\":[\"critical\",\"high\"],\"since\":$SINCE}}"
curl -s https://cloud.tenable.com/vulns/export/$EXPORT_UUID/status -H "$H"
curl -s https://cloud.tenable.com/vulns/export/$EXPORT_UUID/chunks/1 -H "$H"
curl -s https://cloud.tenable.com/assets/$ASSET_UUID -H "$H"
curl -s https://cloud.tenable.com/plugins/plugin/19506 -H "$H"
```
