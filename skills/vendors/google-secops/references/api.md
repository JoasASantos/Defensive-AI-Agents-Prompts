# Google SecOps REST API (Chronicle API) reference

Docs: https://docs.cloud.google.com/chronicle/docs/reference/rest (checked 2026-12).
Only endpoints confirmed on that page are listed; everything else is `TODO-verify`.

## Auth
- Google OAuth 2.0 bearer token: `Authorization: Bearer <access_token>`.
- Scopes accepted: `https://www.googleapis.com/auth/cloud-platform` or `https://www.googleapis.com/auth/chronicle`.
- Get a token: `gcloud auth print-access-token` (user or impersonated SA:
  `gcloud auth print-access-token --impersonate-service-account=secops-reader@<proj>.iam.gserviceaccount.com`),
  or workload identity. Service-account JWT signing needs a crypto library, which is why the bundled script takes a
  ready token from `GOOGLE_OAUTH_ACCESS_TOKEN`.
- IAM: `roles/chronicle.viewer` for reads (permissions such as `chronicle.events.udmSearch`,
  `chronicle.legacies.legacySearchRulesAlerts`); editor-level permissions only on a separate detection-engineering identity.

## Base URLs (regional)
`https://<location>-chronicle.googleapis.com`, where location is the instance location, for example
`us`, `eu`, `europe`, `europe-west2`, `europe-west3`, `asia-southeast1`, `australia-southeast1`, `me-central2`,
`southamerica-east1`, `northamerica-northeast2` (full list on the docs page).

Instance resource name: `projects/{PROJECT}/locations/{LOCATION}/instances/{CUSTOMER_ID}` (referred to as `{instance}`).
Versions: `v1`, `v1beta`, `v1alpha`. The paths below use the version where the method was confirmed.

## Read endpoints (tier R)

| Use case | Method | Notes |
|---|---|---|
| UDM search | `GET /v1beta/{instance}:udmSearch?query=...&timeRange.startTime=...&timeRange.endTime=...&limit=N` | Response `events[]`, `moreDataAvailable`, `stats`. Permission `chronicle.events.udmSearch` |
| Rule alerts | `GET /v1alpha/{instance}/legacy:legacySearchRulesAlerts?timeRange.startTime=...&timeRange.endTime=...&maxNumAlertsToReturn=N` | Max 10,000; `tooManyAlerts` flags truncation; `status` defaults to ACTIVE rules |
| Detections for a rule | `GET /v1alpha/{instance}/legacy:legacySearchDetections` | Parameters: `TODO-verify` (rule ID, time range) |
| Alerts view | `GET /v1alpha/{instance}/legacy:legacyFetchAlertsView` | Parameters: `TODO-verify` |
| List rules | `GET /v1beta/{instance}/rules?pageSize=N&pageToken=...` | |
| Get rule | `GET /v1beta/{instance}/rules/{ruleId}` | Returns YARA-L text |
| Rule deployments | `GET /v1beta/{instance}/rules/{ruleId}/deployments` | |
| Retrohunts | `GET /v1beta/{instance}/rules/{ruleId}/retrohunts`, `GET .../retrohunts/{id}` | |
| Reference lists | `GET /v1beta/{instance}/referenceLists`, `GET /v1beta/{instance}/referenceLists/{name}` | |
| Data table rows | `GET /v1beta/{instance}/dataTables/{table}/dataTableRows` | |
| Watchlists | `GET /v1beta/{instance}/watchlists` | |
| Entity lookup | `GET /v1beta/{instance}:findEntity`, `:findEntityAlerts`, `:summarizeEntity`, `:findRelatedEntities` | Query parameters: `TODO-verify` |
| UDM field values | `GET /v1beta/{instance}:findUdmFieldValues` | Autocomplete for field values |
| Validate query | `GET /v1beta/{instance}:validateQuery` | |
| Validate rule text | `POST /v1beta/{instance}:verifyRuleText` | Read-only validation |

SOAR cases: the SecOps SOAR API is separate (`SOAR_URL`, AppKey header). Endpoint paths: `TODO-verify` (v1beta
`cases` sub-resources such as `caseComments` exist on the Chronicle API page but their methods were not confirmed).
Use the `secops-soar` MCP server for cases.

Google Threat Intelligence / VirusTotal: `https://www.virustotal.com/api/v3/` with header `x-apikey: $VT_APIKEY`
(`/files/{hash}`, `/domains/{domain}`, `/ip_addresses/{ip}`, `/urls/{url_id}`). Treated as tier E.

## Response / change endpoints (tier C/D, approval required)

| Action | Method | Tier |
|---|---|---|
| Create rule | `POST /v1beta/{instance}/rules` | C |
| Modify rule | `PATCH /v1beta/{instance}/rules/{ruleId}` | C |
| Enable/disable rule deployment | `PATCH .../rules/{ruleId}/deployment` | C, `TODO-verify` path |
| Start retrohunt | `POST /v1beta/{instance}/rules/{ruleId}/retrohunts` | C (cost/load) |
| Update reference list | `PATCH /v1beta/{instance}/referenceLists/{name}` | C |
| Data table rows | `POST .../dataTableRows`, `POST .../dataTableRows:bulkCreate`, `DELETE .../dataTableRows/{row}` | C |
| Watchlists | `POST/PATCH/DELETE .../watchlists[/{id}]` | C (delete: D) |

SecOps itself has no host isolation or account disable endpoint; those come from SOAR integrations.
The bundled script does **not** implement any change endpoint.

## Pagination and limits
- List methods use `pageSize` / `pageToken` / `nextPageToken` (Google API convention).
- `udmSearch` uses `limit` and reports `moreDataAvailable`; narrow time ranges instead of paging.
- `legacySearchRulesAlerts`: `maxNumAlertsToReturn` up to 10,000.
- Quotas: per-project Chronicle API quotas apply (HTTP 429 `RESOURCE_EXHAUSTED`); exact values `TODO-verify` in the
  Cloud console Quotas page. Back off exponentially.

## curl examples
```bash
TOKEN="$(gcloud auth print-access-token)"
LOC=us; INSTANCE="projects/${CHRONICLE_PROJECT_ID}/locations/${LOC}/instances/${CHRONICLE_CUSTOMER_ID}"
BASE="https://${LOC}-chronicle.googleapis.com"

# UDM search, last 24 h
curl -sG "$BASE/v1beta/$INSTANCE:udmSearch" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'query=metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "ws-0142"' \
  --data-urlencode "timeRange.startTime=2026-12-19T00:00:00Z" --data-urlencode "timeRange.endTime=2026-12-20T00:00:00Z" \
  --data-urlencode "limit=1000"

# Rule alerts
curl -sG "$BASE/v1alpha/$INSTANCE/legacy:legacySearchRulesAlerts" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "timeRange.startTime=2026-12-19T00:00:00Z" --data-urlencode "timeRange.endTime=2026-12-20T00:00:00Z" \
  --data-urlencode "maxNumAlertsToReturn=1000"

# List rules
curl -s "$BASE/v1beta/$INSTANCE/rules?pageSize=100" -H "Authorization: Bearer $TOKEN"
```
