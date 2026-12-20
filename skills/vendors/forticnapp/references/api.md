# FortiCNAPP (Lacework API 2.0) reference (for agents)

Sources (checked 2026-12):
- FortiCNAPP API reference: https://docs.fortinet.com/document/forticnapp/latest/api-reference
  (API keys and access tokens: `.../api-reference/932048`).
- The tenant-served OpenAPI documentation `https://<account>.lacework.net/api/v2/docs` (no login needed per the
  spec). Paths, bodies, limits and examples below were read from the Lacework API 2.0 OpenAPI 3.0.3 spec
  ("Lacework API 2.0 Documentation", bundled as `lw.yaml` in https://github.com/svuillaume/forticnapp-mcp).
- LQL: https://docs.fortinet.com/document/forticnapp/latest/lql-reference

Anything not confirmed there is marked `TODO-verify`.

## Authentication: API key → bearer token

```bash
TOKEN=$(curl -s -X POST "$FORTICNAPP_API_BASE_URL/api/v2/access/tokens" \
  -H "X-LW-UAKS: $FORTICNAPP_API_SECRET" -H "Content-Type: application/json" \
  -d "{\"keyId\": \"$FORTICNAPP_KEY_ID\", \"expiryTime\": 3600}" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
```

- Response (HTTP 201): `token`, `expiresAt` (RFC 3339). `expiryTime` optional, default 3600 s, max 86400 s.
- Every call: `Authorization: Bearer $TOKEN` and `Content-Type: application/json`.
- API keys are created in **Settings → Configuration → API keys** (account admin or API-key write permission),
  are per account, do not expire, max 20 per user. Use a **service user** with a read-only role for agents.
- Sub-accounts: header `Account-Name: <sub-account>`. Org-level datasets: `Org-Access: true` (org admin only).

## Base URL

`https://<account>.lacework.net` (all paths start with `/api/v2/`). Regional tenants use a regional sub-domain
(for example `<account>.fra.lacework.net`, `TODO-verify` for your tenant). Use the URL shown in your console.

## Request conventions

Search endpoints (`POST .../search`) take:
```json
{"timeFilter": {"startTime": "2026-12-19T00:00:00Z", "endTime": "2026-12-20T00:00:00Z"},
 "filters": [{"field": "severity", "expression": "eq", "value": "Critical"}],
 "returns": ["alertId", "alertName", "alertType", "severity", "status", "startTime"]}
```
- Time formats: `yyyy-MM-dd`, `yyyy-MM-ddTHH`, `yyyy-MM-ddTHH:mm:ssZ`, `yyyy-MM-ddTHH:mm:ss.SSSZ`.
- Default window 24 h; **maximum 7 days per request** (split longer ranges). Omit `endTime` for "now".
- Filter expressions include `eq`, `rlike`, `not_rlike` (others: see "Simple & Advanced Search" in `/api/v2/docs`,
  `TODO-verify` the full list: `ne`, `in`, `not_in`, `like`, `gt`, `lt`...).
- Nested fields with dots or colons are quoted: `"machineTags.\"aws:ec2launchtemplate:version\""`.

## Read endpoints (tiers R/E)

| Use case | Method + path | Notes |
|---|---|---|
| List alerts | `GET /api/v2/Alerts?startTime=&endTime=` | Max 7 days |
| Search alerts | `POST /api/v2/Alerts/search` | Filter fields: `alertId`, `alertType`, `severity`, `status`, `subCategory`, `category`, `source` (`eq`) |
| Alert details | `GET /api/v2/Alerts/{alertId}?scope=` | `scope` required: `Details`, `Investigation`, `Events`, `RelatedAlerts`, `Integrations`, `Timeline`, `ObservationTimeline` |
| Alert entities | `GET /api/v2/Alerts/Entities/{alertId}` | |
| Alert entity context | `GET /api/v2/Alerts/EntityDetails/{alertId}?contextEntityType=Machine|IpAddress&entityValue=` | |
| Evidence / observations | `POST /api/v2/Events/search` | Filters `eventType`, `srcType`, `srcEvent.*` |
| Cloud activities (audit) | `POST /api/v2/CloudActivities/search` (also `GET /api/v2/CloudActivities?startTime=&endTime=`) | Filters e.g. `eventType`, `entityMap.API` (`rlike`), `entityMap.Resource` |
| Compliance evaluations (CSPM) | `POST /api/v2/Configs/ComplianceEvaluations/search` | **`dataset` required**: `AwsCompliance`, `AzureCompliance`, `GcpCompliance`, `K8sCompliance`; last 90 days |
| Cloud resource inventory | `POST /api/v2/Inventory/search` | Body needs `csp` (`AWS`, `Azure`, `GCP`); daily collection |
| Cloud accounts | `GET /api/v2/CloudAccounts`, `POST /api/v2/CloudAccounts/search` | Integrations |
| Machines (agent hosts) | `POST /api/v2/Entities/Machines/search`, `POST /api/v2/Entities/MachineDetails/search` | Online machines in the window; filter `mid`, `hostname`, `primaryIpAddr` |
| Processes, command lines, files, users | `POST /api/v2/Entities/{Processes|CommandLines|Files|NewFileHashes|Users}/search` | |
| Containers, images, pods, packages, apps | `POST /api/v2/Entities/{Containers|Images|K8sPods|Packages|Applications}/search` | |
| Network interfaces, internal IPs | `POST /api/v2/Entities/{NetworkInterfaces|InternalIPAddresses}/search` | |
| Host activities | `POST /api/v2/Activities/{ChangedFiles|Connections|DNSs|UserLogins}/search` | |
| Host vulnerabilities | `POST /api/v2/Vulnerabilities/Hosts/search` | Filter e.g. `vulnId` `eq` `CVE-...`, `severity`, `mid` |
| Container vulnerabilities | `POST /api/v2/Vulnerabilities/Containers/search` | |
| Vulnerability exceptions | `GET /api/v2/VulnerabilityExceptions`, `POST .../search` | |
| Run LQL | `POST /api/v2/Queries/execute` body `{"query": {"queryText": "..."}, "arguments": [{"name": "StartTimeRange", "value": "..."}, {"name": "EndTimeRange", "value": "..."}], "options": {"limit": 1000}}` | Data read; time via arguments |
| Run saved query | `POST /api/v2/Queries/{queryId}/execute` | |
| Validate LQL | `POST /api/v2/Queries/validate` | |
| List queries / policies | `GET /api/v2/Queries`, `GET /api/v2/Policies`, `POST /api/v2/Policies/search`, `GET /api/v2/Policies/{policyId}` | |
| Datasources (LQL schema) | `GET /api/v2/Datasources`, `GET /api/v2/Datasources/{datasource}` | Field names per datasource |
| Audit logs (console/user actions) | `GET /api/v2/AuditLogs`, `POST /api/v2/AuditLogs/search` | |
| Agent inventory | `POST /api/v2/AgentInfo/search` | Agent version/status |

## Response endpoints (tier C/D: human approval required)

FortiCNAPP **cannot** isolate hosts, kill processes, quarantine files or block IOCs. Containment goes through the
EDR, the cloud provider (disable key, deny policy, security group) or Kubernetes. Platform state changes:

| Action | Capability | Tier | Method + path | Notes |
|---|---|---|---|---|
| Comment on alert | `siem.update_alert` | R* | `POST /api/v2/Alerts/{alertId}/comment` body `{"comment": "..."}` | |
| Close alert | `siem.update_alert` | R* (irreversible) | `POST /api/v2/Alerts/{alertId}/close` body `{"reason": 1, "comment": "..."}` | Reasons: 0 Other (comment required), 1 False positive, 2 Not enough information, 3 Malicious and have resolution in place, 4 Expected because of routine testing, 5 Expected behavior. **A closed alert cannot be reopened.** Returns 204 |
| Create LQL query / policy | `siem.deploy_rule` | C | `POST /api/v2/Queries`, `POST /api/v2/Policies`; update `PATCH .../{id}`; delete `DELETE .../{id}` | Detection-engineering review |
| Vulnerability exception | — | C | `POST /api/v2/VulnerabilityExceptions`, `PATCH/DELETE .../{exceptionGuid}` | Hides findings |
| Trigger inventory scan | — | R* | `POST /api/v2/Inventory/scan?csp=AWS` | Rate-limited |
| Trigger container scan | — | R* | `POST /api/v2/Vulnerabilities/Containers/scan` | 10 calls/hour per key (spec, scan APIs) |

## Pagination

Responses that page carry `paging: {rows, totalRows, urls: {nextPage}}`. Send `GET <nextPage>` (full URL, same two
headers) until `nextPage` is null. Next-page URLs are valid for 24 h. Limits: 5,000 rows per page, 500,000 rows per
result set. No `paging` field = no pagination for that API.

## Rate limits

480 requests per hour per user, per API functionality (token bucket per functionality). HTTP 429 when exceeded.
Headers: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (seconds until a request is allowed).
POST bodies are limited to 1 MB. The script backs off on 429 using `RateLimit-Reset`.

## curl examples

```bash
# Open critical alerts, last 24 h
curl -s -X POST "$FORTICNAPP_API_BASE_URL/api/v2/Alerts/search" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"timeFilter": {"startTime": "2026-12-19T00:00:00Z", "endTime": "2026-12-20T00:00:00Z"},
  "filters": [{"field": "severity", "expression": "eq", "value": "Critical"}, {"field": "status", "expression": "eq", "value": "Open"}]}'

# Alert investigation detail
curl -s "$FORTICNAPP_API_BASE_URL/api/v2/Alerts/<alertId>?scope=Investigation" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json"

# Hosts exposed to a CVE
curl -s -X POST "$FORTICNAPP_API_BASE_URL/api/v2/Vulnerabilities/Hosts/search" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"filters": [{"field": "vulnId", "expression": "eq", "value": "CVE-2024-3094"}]}'

# LQL: CloudTrail CreateAccessKey calls
curl -s -X POST "$FORTICNAPP_API_BASE_URL/api/v2/Queries/execute" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"query": {"queryText": "{ source { CloudTrailRawEvents } filter { EVENT_NAME = '"'"'CreateAccessKey'"'"' } return distinct { EVENT_TIME, EVENT_NAME, EVENT } }"},
  "arguments": [{"name": "StartTimeRange", "value": "2026-12-19T00:00:00Z"}, {"name": "EndTimeRange", "value": "2026-12-20T00:00:00Z"}]}'

# R* — close an alert as false positive (irreversible; only after analyst confirmation)
curl -s -X POST "$FORTICNAPP_API_BASE_URL/api/v2/Alerts/<alertId>/close" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"reason": 1, "comment": "FP per case CASE-123"}'
```

## Script

`scripts/forticnapp_api.py` wraps the confirmed read endpoints (`alerts`, `alert`, `events`, `machines`, `host`,
`vulns`, `container-vulns`, `compliance`, `inventory`, `cloud-activities`, `lql`, `datasources`, `policies`) and two
gated alert-state actions (`comment`, `close`) that only run with `--execute --confirm <alertId>`. Standard library
only; not tested against a live tenant.
