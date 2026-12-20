# Fleet (osquery) REST API reference (for agents)

Checked: 2026-12 against https://fleetdm.com/docs/rest-api/rest-api (source
https://github.com/fleetdm/fleet/blob/main/docs/API/rest-api.md) and the v4.96.0 tag of the same file.
MCP guide: https://fleetdm.com/guides/fleet-mcp

## Auth
- `Authorization: Bearer <token>` on every request. Use an **API-only user** token:
  `POST /api/v1/fleet/users/api_only` with `name`, `global_role` **or** `fleets` (per-fleet roles), and optionally
  `api_endpoints` (Fleet Premium: list of `{method, path}` the token may call).
- Base URL: your Fleet server, e.g. `https://fleet.example.com`. Fleet-managed cloud uses your tenant URL; there
  are no shared regional endpoints.
- Roles: `observer` (read), `observer_plus` (read + live reports), `technician`, `maintainer` (scripts, lock),
  `admin`. Keep read and response tokens separate.

## Version drift
| Concept | Fleet 5 docs (main) | Fleet 4.9x (v4.96.0) |
|---|---|---|
| Fleet/team scope | `fleet_id`, `/fleets/:id` | `fleets` in 4.96 docs; `teams`/`team_id` in older 4.x (TODO-verify per version) |
| Saved queries | `/api/v1/fleet/reports`, `POST /api/v1/fleet/reports/run` | `/api/v1/fleet/queries`, `POST /api/v1/fleet/queries/run` |
| Policies | `GET /api/v1/fleet/policies?fleet_id=` | `GET /api/v1/fleet/global/policies`, `GET /api/v1/fleet/fleets/:id/policies` |
| Host by identifier | `GET /api/v1/fleet/hosts/:id` accepts id, serial, UUID, hostname | `GET /api/v1/fleet/hosts/identifier/:identifier` |

Check the server with `GET /api/v1/fleet/version`.

## Read endpoints (tier R)

| Use case | Method + path | Key params | Min role |
|---|---|---|---|
| List/search hosts | `GET /api/v1/fleet/hosts` | `query` (hostname, serial, UUID, IPv4, end-user email), `status`, `fleet_id`, `policy_id`+`policy_response`, `software_version_id`, `vulnerability` (CVE), `page`, `per_page`, `order_key` | observer |
| Count hosts | `GET /api/v1/fleet/hosts/count` | same filters | observer |
| Get host | `GET /api/v1/fleet/hosts/:id` | `exclude_software` | observer |
| Host software | `GET /api/v1/fleet/hosts/:id/software` | `vulnerable`, `query`, `page`, `per_page` | observer |
| Host past activities | `GET /api/v1/fleet/hosts/:id/activities` | `page`, `per_page` | observer |
| Host saved-report results | `GET /api/v1/fleet/hosts/:id/reports/:report_id` | | observer |
| Live report on one host | `POST /api/v1/fleet/hosts/:id/query` body `{"query": "<SQL>"}` | waits up to `FLEET_LIVE_QUERY_REST_PERIOD` (25 s) | observer_plus |
| Live report on many hosts | `POST /api/v1/fleet/reports/run` body `{"query" or "report_id", "selected": {"hosts":[], "labels":[], "fleets":[]}}` | returns a campaign | observer_plus (observer only with `report_id` + `observer_can_run`) |
| Saved reports | `GET /api/v1/fleet/reports`, `GET /api/v1/fleet/reports/:id/report` | | observer |
| Policies | `GET /api/v1/fleet/policies`, `GET /api/v1/fleet/policies/:id` | `fleet_id`, `merge_inherited` | observer |
| Hosts failing a policy | `GET /api/v1/fleet/hosts?policy_id=<id>&policy_response=failing` | | observer |
| Software versions | `GET /api/v1/fleet/software/versions` | `query` (name, version, cve), `vulnerable`, `fleet_id` | observer |
| Software titles | `GET /api/v1/fleet/software/titles`, `/titles/:id` | | observer |
| Vulnerabilities | `GET /api/v1/fleet/vulnerabilities` | `query` (CVE), `exploit=true` (CISA KEV, Premium), `order_key` (`cvss_score`, `epss_probability`, `hosts_count`...) | observer |
| One CVE | `GET /api/v1/fleet/vulnerabilities/:cve` | | observer |
| Audit log | `GET /api/v1/fleet/activities` | `activity_type`, `start_created_at`, `end_created_at`, `query` (actor) | observer (TODO-verify) |
| Labels | `GET /api/v1/fleet/labels`, `GET /api/v1/fleet/labels/:id/hosts` | | observer |
| Script result | `GET /api/v1/fleet/scripts/results/:execution_id` | | observer |
| File carves | `GET /api/v1/fleet/carves`, `/carves/:id`, `/carves/:id/block/:block_id` | | TODO-verify |

## Response endpoints (state-changing)

| Action | Tier | Method + path | Verify | Rollback |
|---|---|---|---|---|
| Lock host (macOS/iOS need MDM; Windows/Linux need scripts enabled) | C | `POST /api/v1/fleet/hosts/:id/lock` (`view_pin=true` for macOS/Android PIN) | `GET /hosts/:id` → `mdm.device_status`, `mdm.pending_action` | `POST /api/v1/fleet/hosts/:id/unlock` |
| Unlock host | C | `POST /api/v1/fleet/hosts/:id/unlock` (422 while lock/wipe pending, 409 if already unlocked) | same | lock again |
| Run script | C | `POST /api/v1/fleet/scripts/run` body `host_id` + one of `script_id`, `script_contents` (< 10,000 chars), `script_name`+`fleet_id` → 202 with `execution_id` | `GET /scripts/results/:execution_id` | script-specific |
| Batch script | C | `POST /api/v1/fleet/scripts/run/batch`; cancel `POST /api/v1/fleet/scripts/batch/:batch_execution_id/cancel` | `GET /scripts/batch/:id/host_results` | cancel |
| Refetch host vitals | R* | `POST /api/v1/fleet/hosts/:id/refetch` | | n/a |
| Wipe host | **D** | `POST /api/v1/fleet/hosts/:id/wipe` | `mdm.device_status` | **none** |
| Delete host | D | `DELETE /api/v1/fleet/hosts/:id` | | host re-enrolls only if agent remains |

There is no network-isolation endpoint in Fleet. "Lock" locks the device for the user; treat it as a different
containment type in playbooks.

## Pagination, limits
- `page` (from 0) and `per_page`; some lists return `meta.has_next_results`. Activities default to 10,000 rows when unpaged.
- `populate_software`, `query`, `device_mapping` with large `per_page` can overload Fleet: keep `per_page` ≤ 50.
- `429 Too Many Requests` with `retry-after: N` seconds; the script waits and retries.
- Request bodies are capped by `FLEET_SERVER_DEFAULT_MAX_REQUEST_BODY_SIZE` (1 MiB default).

## curl examples
```bash
curl -sS -H "Authorization: Bearer $FLEET_API_TOKEN" "$FLEET_URL/api/v1/fleet/hosts?query=WS-0142&per_page=20"
curl -sS -H "Authorization: Bearer $FLEET_API_TOKEN" "$FLEET_URL/api/v1/fleet/hosts?vulnerability=CVE-2024-3094&per_page=50"
curl -sS -X POST -H "Authorization: Bearer $FLEET_API_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"SELECT pid, name, cmdline FROM processes WHERE on_disk = 0;"}' "$FLEET_URL/api/v1/fleet/hosts/123/query"
curl -sS -H "Authorization: Bearer $FLEET_API_TOKEN" "$FLEET_URL/api/v1/fleet/vulnerabilities?exploit=true&order_key=epss_probability&order_direction=desc"
# Tier C, only after approval, with the separate response token:
curl -sS -X POST -H "Authorization: Bearer $FLEET_RESPONSE_TOKEN" "$FLEET_URL/api/v1/fleet/hosts/123/lock"
```

## Bundled script
`scripts/osquery_fleet_api.py` (standard library only). Read: `hosts`, `host`, `host-software`, `live`,
`vulns`, `cve`, `software`, `policies`, `activities`, `host-activities`, `script-result`, `version`.
Gated (dry-run unless `--execute --confirm <host_id>`): `lock`, `unlock`, `run-script --script-id`.
Wipe and delete are deliberately not implemented.
