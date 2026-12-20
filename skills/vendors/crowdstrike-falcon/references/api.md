# CrowdStrike Falcon API reference (for agents)

Sources (checked 2026-12):
- Official API reference: https://developer.crowdstrike.com/api-reference/ (per-collection pages, e.g.
  `/api-reference/collections/hosts/`, `/alerts/`, `/ngsiem/`, `/ioc/`, `/spotlight-vulnerabilities/`,
  `/real-time-response/`).
- Endpoint paths and methods cross-checked in CrowdStrike's official SDK FalconPy
  (https://github.com/CrowdStrike/falconpy, `src/falconpy/_endpoint/*.py`).
- The full Swagger and rate-limit details are in the Falcon console docs (login required).

Anything not confirmed in those sources is marked `TODO-verify`.

## Authentication: OAuth2 client credentials

```bash
TOKEN=$(curl -s -X POST "$FALCON_BASE_URL/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=$FALCON_CLIENT_ID" \
  --data-urlencode "client_secret=$FALCON_CLIENT_SECRET" | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
```

- Response: `access_token`, `token_type` (`bearer`), `expires_in` (seconds; cache and refresh before expiry).
- Send `Authorization: Bearer $TOKEN` on every call. Revoke with `POST /oauth2/revoke` when done.
- Multi-CID (Flight Control) parents can pass `member_cid` in the token request (`TODO-verify` for your setup).

## Base URLs (regional clouds)

| Cloud | Base URL |
|---|---|
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |

## Read endpoints (tiers R/E)

| Use case | Method + path | Scope | Notes |
|---|---|---|---|
| Search alert IDs | `GET /alerts/queries/alerts/v2?filter=&limit=&offset=&sort=` | Alerts: read | FQL filter; `limit` max 10000 |
| Alert details | `POST /alerts/entities/alerts/v2` body `{"composite_ids": [...]}` | Alerts: read | |
| Alerts, combined (large pulls) | `POST /alerts/combined/alerts/v1` | Alerts: read | Cursor-based (`after`); `TODO-verify` body shape |
| Search host IDs | `GET /devices/queries/devices/v1?filter=&limit=&offset=` | Hosts: read | |
| Search hosts, full records | `GET /devices/combined/devices/v1?filter=&limit=` | Hosts: read | Replaces the deprecated scroll endpoint |
| Host details | `GET /devices/entities/devices/v2?ids=<aid>&ids=<aid>` | Hosts: read | Up to 100 IDs |
| Login history | `POST /devices/combined/devices/login-history/v2` body `{"ids": [...]}` | Hosts: read | |
| Event search (NG-SIEM), start | `POST /humio/api/v1/repositories/{repository}/queryjobs` body `{"queryString": "...", "start": "...", "end": "...", "isLive": false}` | NGSIEM: read/write (`TODO-verify`) | Returns job `id`. Repos: `search-all`, `investigate_view`, `xdr`, `third-party` (tenant-dependent) |
| Event search, poll / results | `GET /humio/api/v1/repositories/{repository}/queryjobs/{id}` | NGSIEM | Poll until `done: true`; events in `events` |
| Event search, stop | `DELETE /humio/api/v1/repositories/{repository}/queryjobs/{id}` | NGSIEM | |
| Process details | `GET /processes/entities/processes/v1?ids=pid:<aid>:<process_id>` | IOCs: read | `TODO-verify` ID format |
| Hosts that saw a custom IOC | `GET /indicators/queries/devices/v1?type=&value=` | IOCs: read | Prevalence of a hash/domain |
| Count of hosts that saw a custom IOC | `GET /indicators/aggregates/devices-count/v1?type=&value=` | IOCs: read | |
| Custom IOCs (combined) | `GET /iocs/combined/indicator/v1?filter=` | IOC Management: read | |
| Vulnerabilities (Spotlight) | `GET /spotlight/combined/vulnerabilities/v1?filter=&limit=&after=&facet=` | Vulnerabilities: read | `filter` **required**; cursor `after`, max `limit` 5000 |
| Intel indicators | `GET /intel/combined/indicators/v1?filter=` | Indicators (Falcon Intelligence): read | |
| Identity Protection (users, risk, timeline) | `POST /identity-protection/combined/graphql/v1` body `{"query": "..."}` | Identity Protection GraphQL: write (+ entity/timeline read) | GraphQL schema in console docs (`TODO-verify` queries) |
| Quarantined files | `GET /quarantine/queries/quarantined-files/v1?filter=`, `POST /quarantine/entities/quarantined-files/GET/v1` | Quarantined Files: read | |
| Sandbox upload (tier E, ask first) | `POST /samples/entities/samples/v2` | Sample uploads: write | Then submit |
| Sandbox submit (tier E) | `POST /falconx/entities/submissions/v1` | Sandbox (Falcon Intelligence): write | `TODO-verify` body |

Retired: the Detects API (`/detects/...`) was replaced by Alerts; the Incidents API (`/incidents/...`) was marked
deprecated with removal announced for March 2026. Do not build on them.

## Response endpoints (tier C/D: human approval required)

| Action | Capability | Tier | Method + path | Scope |
|---|---|---|---|---|
| Contain host | `edr.isolate_host` | C | `POST /devices/entities/devices-actions/v2?action_name=contain` body `{"ids": ["<aid>"]}` | Hosts: write |
| Lift containment | `edr.release_host` | C | same, `action_name=lift_containment` | Hosts: write |
| Suppress / unsuppress detections on a host | — | C | same, `action_name=detection_suppress` / `detection_unsuppress` | Hosts: write |
| Hide / unhide host | — | C | same, `action_name=hide_host` / `unhide_host` | Hosts: write |
| Block or detect IOC | `edr.add_ioc_block` | C | `POST /iocs/entities/indicators/v1` body `{"indicators": [{"type": "sha256", "value": "...", "action": "prevent", "platforms": ["windows"], "severity": "high", "description": "...", "applied_globally": true, "expiration": "..."}]}` | IOC Management: write |
| Remove IOC (rollback) | — | C | `DELETE /iocs/entities/indicators/v1?ids=` | IOC Management: write |
| Update alert (status, assignee, comment) | `siem.update_alert` | R* | `PATCH /alerts/entities/alerts/v3` body `{"composite_ids": [...], "action_parameters": [{"name": "update_status", "value": "in_progress"}, {"name": "append_comment", "value": "..."}]}` | Alerts: write |
| RTR session | `edr.collect_artifacts` | R (opens session) | `POST /real-time-response/entities/sessions/v1` body `{"device_id": "<aid>"}`; delete with `DELETE ...sessions/v1?session_id=` | Real time response: read/write |
| RTR read-only command | `edr.collect_artifacts` | R | `POST /real-time-response/entities/command/v1` body `{"session_id", "base_command", "command_string"}` | Real time response: read |
| RTR active responder (e.g. `kill`, `get`, `rm`) | `edr.kill_process`, `edr.collect_artifacts` | C | `POST /real-time-response/entities/active-responder-command/v1`; status `GET` same path | Real time response: write (`TODO-verify` command list per RTR role) |
| Batch file `get` | `edr.collect_artifacts` | R/C | `POST /real-time-response/combined/batch-init-session/v1`, then `POST /real-time-response/combined/batch-get-command/v1` | Real time response: write |
| Quarantine actions (release, unrelease, delete) | — | C/D | `PATCH /quarantine/entities/quarantined-files/v1`; count first with `GET /quarantine/aggregates/action-update-count/v1` | Quarantined Files: write |

## Pagination

- `queries/*` endpoints: `offset` + `limit`; response `meta.pagination.{offset,limit,total}`. Loop until `offset >= total`.
- Spotlight combined and some combined endpoints: cursor `after` = `meta.pagination.after` from the previous response.
- NG-SIEM: job-based; one result set per job (bounded by the query's own `head()`/`tail()` and server limits).

## Rate limits

The API returns HTTP 429 when the per-customer limit is exceeded, with rate-limit headers such as
`X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-RetryAfter` (epoch seconds) — `TODO-verify`
exact header names and limits in the console docs. Back off and retry; the script does this automatically.

## curl examples

```bash
# New high-severity alerts since a date
curl -s -G "$FALCON_BASE_URL/alerts/queries/alerts/v2" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "filter=status:'new'+severity:>=70+created_timestamp:>'2026-12-19T00:00:00Z'" \
  --data-urlencode "limit=100"

curl -s -X POST "$FALCON_BASE_URL/alerts/entities/alerts/v2" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"composite_ids": ["<composite_id>"]}'

# Host lookup
curl -s -G "$FALCON_BASE_URL/devices/queries/devices/v1" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "filter=hostname:'WS-0142'"
curl -s -G "$FALCON_BASE_URL/devices/entities/devices/v2" -H "Authorization: Bearer $TOKEN" --data-urlencode "ids=<aid>"

# NG-SIEM search job
curl -s -X POST "$FALCON_BASE_URL/humio/api/v1/repositories/search-all/queryjobs" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"queryString": "#event_simpleName=ProcessRollup2 ComputerName=WS-0142 | head(50)", "start": "1d", "isLive": false}'
curl -s "$FALCON_BASE_URL/humio/api/v1/repositories/search-all/queryjobs/<job_id>" -H "Authorization: Bearer $TOKEN"

# Tier C — contain a host (ONLY after approval)
curl -s -X POST "$FALCON_BASE_URL/devices/entities/devices-actions/v2?action_name=contain" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"ids": ["<aid>"]}'
```

`start` accepts LogScale relative times (`1d`, `24h`) or epoch ms (`TODO-verify` ISO 8601 support on this
endpoint; falcon-mcp passes ISO 8601 through its own tool).

## Script

`scripts/crowdstrike_falcon_api.py` wraps the confirmed read endpoints (alerts, alert, hosts, host, search,
vulns, iocs, ioc-prevalence) and two gated response actions (`contain`, `lift-containment`) that only run with
`--execute --confirm <aid>`. Standard library only; not tested against a live tenant.
