# Forcepoint API reference (blue-team subset)

Sources (checked 2026-12):
- DLP REST API guide v10.x: https://help.forcepoint.com/dlp/10/restapi/index.html (same surface in 9.0:
  https://help.forcepoint.com/dlp/90/restapi/ ; v8.9 PDF: https://www.websense.com/content/support/library/data/v89/rest_api/DLP%20REST%20API%20Guide.pdf)
  - Authentication process: https://help.forcepoint.com/dlp/10/restapi/A0AEF442-C3FC-48C2-8A21-BD82922CD645.html
  - Get Incidents: https://help.forcepoint.com/dlp/10/restapi/7DAC5768-4C59-492A-B7F5-AD75D349215F.html
  - Update Incidents root parameters: https://help.forcepoint.com/dlp/10/restapi/386B8848-6675-4CF9-9A58-06D0C9A8A562.html
  - Get Policy APIs: https://help.forcepoint.com/dlp/10/restapi/3CE93266-7D5D-474B-872F-796CFF5718BF.html
- Forcepoint ONE SSE legacy log export: https://help.forcepoint.com/fpone/sse_admin/prod/oxy_ex-1/deployment_guide/guid-58f76f66-45d3-41ea-bc4b-c43ff220c4ac.html
- Forcepoint Insights Export API: https://help.forcepoint.com/insights/en-us/userguide/guid-8c9547fd-851d-429c-a8b1-672de556b239.html

## 1. Forcepoint DLP (on-prem Security Manager)

Base URL: `https://<DLP Manager IP or FQDN>:<DLP Manager port>` (port is installation-specific, `TODO-verify`; commonly the
Security Manager HTTPS port). All paths below start with `/dlp/rest/v1`.

### Authentication (two-step JWT)
1. `POST /dlp/rest/v1/auth/refresh-token` with **headers** `username` and `password` (no body). Only an **Application**
   administrator can get a refresh token; a User (network) administrator gets 403. Response fields (v8.9 example):
   `refresh_token`, `refresh_expires_in`, `access_token`, `access_expires_in`, `token_type`.
2. `POST /dlp/rest/v1/auth/access-token` with header `refresh-token: Bearer <refresh_token>`. Response: `access_token`,
   `access_expires_in`, `token_type`. Access tokens expire after **15 minutes** (v10.x docs).
3. Call APIs with `Authorization: Bearer <access_token>`. Using the refresh token on incident APIs returns 403.

### Read endpoints (tier R)

| Use | Method + path | Notes |
|---|---|---|
| Incidents by filters | `POST /incidents` | Body: `type` (`INCIDENTS` or `DISCOVERY`, one per response), `from_date`, `to_date` (`dd/MM/yyyy HH:mm:ss`), `sort_by` (`INSERT_DATE` in examples), optional flat filters: `status`, `severity`, `action`, `policies`, `channel`, `source`, `destination`, `detected_by`, `analyzed_by`, `event_id`, `endpoint_type`, `assigned_to`, `tag`. A hidden default filter excludes false positives, like the UI |
| Incidents by IDs | `POST /incidents` | Either an ID list **or** filters, not both. List fields `ids` / `event_ids` (`TODO-verify` exact `ids` key in your version), max 1,000 |
| Enabled policies | `GET /policy/enabled-names?type=<policy type>` | |
| Rules and classifiers | `GET /policy/rules?policyName=<name>` | |
| Rule severity and action | `GET /policy/rules/severity-action?policyName=<name>` | |
| Rule sources and destinations | `GET /policy/rules/source-destination?policyName=<name>` | |
| All rule exceptions | `GET /policy/rules/exceptions/all?type=<policy type>` | |
| Rule exception details | `GET /policy/rules/exceptions?type=&policyName=&ruleName=` | |

Policy `type` values (`DLP`, `DISCOVERY`, ...): `TODO-verify` on the per-endpoint pages.

Incident response fields (v10 response example): top level `incidents[]`, `total_count`, `total_returned`,
`not_found_ids`; per incident `id`, `event_id`, `partition_index`, `incident_time`, `event_time`, `severity`, `action`,
`status`, `tag`, `channel`, `policies`, `source` (object, e.g. `email_address`, host, login), `destination`,
`detected_by`, `analyzed_by`, `maximum_matches`, `transaction_size`, `file_name`, `violation_triggers` (rules and
classifiers), `details`, `ignored_incidents`, `released_incident`, history. Exact nested names: `TODO-verify` against a
live response (the published example is malformed JSON).

Status codes (Get Incidents): 200 success, 400 bad request, 403 authentication failed, **420 no incidents found**.

### Workflow / response endpoint (R* and above: approval required for anything but notes)

| Action | Method + path | Body |
|---|---|---|
| Update incidents | `POST /incidents/update` | `type`, `action_type`, `value`, `comment`, and **one of** `incident_keys` (`[{incident_id, partition_index}]`) or `event_ids`; `scan_partitions` `NONE` (default: partition_index required, else 400) / `ALL` / `LAST_ACTIVE` (last two partitions). Max 1,000 keys or event IDs |

`action_type` values: `STATUS` (`NEW`, `IN_PROCESS`, `CLOSE`, `FALSE_POSITIVE`, `ESCALATED` or a custom status),
`SEVERITY` (`HIGH`, `MEDIUM`, `LOW`), `ASSIGN_TO` (admin name), `ADD_COMMENT` (`comment` required), `TAG`
(max 100 chars), `FALSE_POSITIVE` (`1` ignore, `0` include), **`RELEASE`** (releases blocked/quarantined
email or data: **tier C/D, never from the agent**; the script refuses it).

Policy create/update APIs and Deploy APIs exist (`Create and Update Policy APIs`, `Deploy APIs` sections). They change
enforcement: **do not automate**; route through change management.

There is no endpoint-isolation, user-disable or IOC-block action in Forcepoint DLP: containment happens in the EDR/IdP.

### Limits and pagination
- Max **10,000 incidents per response**, no cursor. Split the time window (the script halves windows that hit the cap).
- Dates are interpreted in the Manager's time zone (`TODO-verify`); the script uses `FP_DLP_TZ_OFFSET`.
- Rate limits: not documented (`TODO-verify`); the script backs off on 429/5xx.

### curl
```bash
RT=$(curl -s --cacert "$FP_DLP_CA_BUNDLE" -X POST "$FP_DLP_URL/dlp/rest/v1/auth/refresh-token" \
  -H "username: $FP_DLP_USERNAME" -H "password: $FP_DLP_PASSWORD" | python3 -c 'import sys,json;print(json.load(sys.stdin)["refresh_token"])')
AT=$(curl -s --cacert "$FP_DLP_CA_BUNDLE" -X POST "$FP_DLP_URL/dlp/rest/v1/auth/access-token" \
  -H "refresh-token: Bearer $RT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

curl -s --cacert "$FP_DLP_CA_BUNDLE" -X POST "$FP_DLP_URL/dlp/rest/v1/incidents" \
  -H "Authorization: Bearer $AT" -H "Content-Type: application/json" \
  -d '{"type":"INCIDENTS","sort_by":"INSERT_DATE","from_date":"19/12/2026 00:00:00","to_date":"20/12/2026 00:00:00","severity":"HIGH"}'

# R* (after approval, response credential): add a comment
curl -s --cacert "$FP_DLP_CA_BUNDLE" -X POST "$FP_DLP_URL/dlp/rest/v1/incidents/update" \
  -H "Authorization: Bearer $AT_RESPONSE" -H "Content-Type: application/json" \
  -d '{"type":"INCIDENTS","action_type":"ADD_COMMENT","comment":"SOC: under investigation, case IR-123","incident_keys":[{"incident_id":2719662,"partition_index":20261219}]}'
```

## 2. Forcepoint ONE SSE: legacy log export (ex-Bitglass)

Marked by Forcepoint as **legacy, approaching end of support**; prefer the Insights export (section 3).

- `POST https://portal.bitglass.com/api/bitglassapi/logs/v1/` with `cv` (collector version, required, values
  `TODO-verify`), `responseformat=json`, `type`, and `startdate` (`%Y-%m-%dT%H:%M:%SZ`, first call) or `nextpagetoken`
  (subsequent calls; never both). The doc is ambiguous whether these go in the query string or a JSON body (`TODO-verify`;
  the script uses the query string).
- `type`: `cloudsummary`, `cloudaudit`, `access`, `admin`, `swgweb`, `swgwebdlp`, `healthproxy`, `healthapi`,
  `healthsystem` (`ztna` also listed).
- Auth: the page's error table describes HTTP **Basic** with a sysadmin user and the "API" setting enabled; integration
  guides recommend an **OAuth token** from *Settings → API Interface → OAuth* (Bearer, `TODO-verify` header form).
- Response: `status`, `nextpagetoken`, `response.{dataformat,dataencoding,data}`.
- Quota: **300 requests per day per log type**, resets 00:00 UTC; headers `X-RateLimit-Limit`, `X-RateLimit-Remaining`,
  `X-RateLimit-Reset`; HTTP 429 when exceeded.
- Regional portals (for example `portal.us.bitglass.net`): `TODO-verify` for your tenant.

## 3. Forcepoint Insights Export API

1. Token: `POST https://portal.forcepointone.com/api/apikeys/token` with header `X-API-KEY: <key>`; valid 3600 s.
   Response token field name `TODO-verify` (script accepts `access_token` or `token`).
2. Export: `POST https://<tenant>.insights.forcepointone.com/api/export/{PPCODE}/{COLLECTION}` with
   `Authorization: Bearer <token>` and body `{"fields": [], "starttime": "YYYY-MM-DD HH:MM:SS", "offset": 0, "limit": 2000,
   "filters": {...}}`.
   - `PPCODE` `SSE`: `Admin`, `DLP`, `CASBInline`, `CASBAPI`, `SWG`, `Health`, `ZTNA`.
   - `PPCODE` `DS` (Data Security Cloud DLP): `DLPIncidents` (one record per incident), `DLPIncidentsAll` (one per update, for SIEM).
   - Data comes in 24 h windows from `starttime`, ascending by `eventinsertedtime`; `offset` is valid only inside the
     window (record vs page semantics `TODO-verify`). Max 2,000 records per request. Filters do not work on arrays.
   - Rate limits and retention: not stated (`TODO-verify`).

```bash
TOKEN=$(curl -s -X POST https://portal.forcepointone.com/api/apikeys/token -H "X-API-KEY: $FP_INSIGHTS_API_KEY" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("access_token") or d.get("token"))')
curl -s -X POST "$FP_INSIGHTS_URL/api/export/DS/DLPIncidents" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"fields":[],"starttime":"2026-12-19 00:00:00","offset":0,"limit":2000}'
```

## Script
`scripts/forcepoint_api.py` implements all of the above read calls plus a dry-run-by-default `update-incidents`
(no RELEASE). It is not tested against a live tenant.
