# Microsoft Sentinel API reference (checked 2026-12)

Sentinel has two API surfaces:
1. **Azure Resource Manager, provider `Microsoft.SecurityInsights`** (incidents, alerts, entities, comments,
   analytics rules, watchlists, playbook trigger). Docs: https://learn.microsoft.com/rest/api/securityinsights/
   Current stable `api-version`: **2025-09-01** (older: 2024-03-01, 2024-09-01, 2025-03-01, 2025-06-01).
2. **Azure Monitor Logs query API** (KQL over the workspace's analytics tier).
   Docs: https://learn.microsoft.com/azure/azure-monitor/logs/api/request-format

The data lake is queried through the MCP tool `query_lake` (no separate public REST endpoint documented here:
`TODO-verify`).

## Authentication

OAuth2 client credentials against Microsoft Entra ID:

```bash
curl -s -X POST "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token" \
  -d grant_type=client_credentials \
  -d client_id="${SENTINEL_CLIENT_ID}" \
  --data-urlencode client_secret="${SENTINEL_CLIENT_SECRET}" \
  -d scope="https://management.azure.com/.default"        # ARM; use https://api.loganalytics.io/.default for queries
```

Or reuse an Azure CLI login: `az account get-access-token --resource https://management.azure.com`.

| Cloud | Login | ARM | Logs query |
|---|---|---|---|
| Public | `login.microsoftonline.com` | `management.azure.com` | `api.loganalytics.io` (also `api.loganalytics.azure.com`) |
| US Gov | `login.microsoftonline.us` | `management.usgovcloudapi.net` | `api.loganalytics.us` (`TODO-verify`) |
| China | `login.chinacloudapi.cn` | `management.chinacloudapi.cn` | `TODO-verify` |

## Roles (Azure RBAC on the workspace or its resource group)

| Use | Built-in role |
|---|---|
| Read incidents, rules, watchlists | Microsoft Sentinel Reader |
| Run KQL via Logs query API | Log Analytics Reader (or Sentinel Reader, which includes workspace read) |
| Update incidents, add comments (R*) | Microsoft Sentinel Responder |
| Trigger playbooks (C) | Microsoft Sentinel Playbook Operator |
| Create/modify analytics rules, watchlists (C) | Microsoft Sentinel Contributor |

## Base path

```
WS=https://management.azure.com/subscriptions/${SENTINEL_SUBSCRIPTION_ID}/resourceGroups/${SENTINEL_RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/${SENTINEL_WORKSPACE_NAME}/providers/Microsoft.SecurityInsights
V=api-version=2025-09-01
```

## Read endpoints (tier R)

| Use case | Method + path | Doc |
|---|---|---|
| List incidents (`$filter`, `$orderby`, `$top` ≤ 1000, `$skipToken`) | `GET $WS/incidents?$V` | https://learn.microsoft.com/rest/api/securityinsights/incidents/list |
| Get incident | `GET $WS/incidents/{incidentId}?$V` | …/incidents/get |
| Alerts of an incident | `POST $WS/incidents/{incidentId}/alerts?$V` | …/incidents/list-alerts |
| Entities of an incident | `POST $WS/incidents/{incidentId}/entities?$V` | …/incidents/list-entities |
| Bookmarks of an incident | `POST $WS/incidents/{incidentId}/bookmarks?$V` | …/incidents/list-bookmarks |
| Incident comments | `GET $WS/incidents/{incidentId}/comments?$V` | …/incident-comments/list |
| Analytics rules | `GET $WS/alertRules?$V` | …/alert-rules/list |
| Watchlists / items | `GET $WS/watchlists?$V`, `GET $WS/watchlists/{alias}/watchlistItems?$V` | …/watchlists/list, …/watchlist-items/list |
| KQL query (events, sign-ins, devices…) | `POST https://api.loganalytics.io/v1/workspaces/{workspaceId}/query` body `{"query": "...", "timespan": "P1D"}` | request-format page above |

Note the incident **alerts/entities** operations are `POST` although they only read.

```bash
TOKEN=$(az account get-access-token --resource https://management.azure.com --query accessToken -o tsv)
curl -s -H "Authorization: Bearer $TOKEN" \
  "$WS/incidents?$V&\$filter=properties/status%20eq%20'New'&\$orderby=properties/createdTimeUtc%20desc&\$top=50"

LA_TOKEN=$(az account get-access-token --resource https://api.loganalytics.io --query accessToken -o tsv)
curl -s -X POST -H "Authorization: Bearer $LA_TOKEN" -H "Content-Type: application/json" \
  "https://api.loganalytics.io/v1/workspaces/${SENTINEL_WORKSPACE_ID}/query" \
  -d '{"query":"SigninLogs | where ResultType != \"0\" | summarize count() by UserPrincipalName | top 20 by count_","timespan":"P1D"}'
```

Query response shape: `{"tables":[{"name":"PrimaryResult","columns":[{"name":..,"type":..}],"rows":[[..]]}]}`.

## State-changing endpoints

| Action | Tier | Method + path | Notes |
|---|---|---|---|
| Update incident (status, severity, owner, classification) | R* | `PUT $WS/incidents/{incidentId}?$V` | Full object: `title`, `severity`, `status` required; send current `etag`. Closing requires `classification` (+ reason) |
| Add comment | R* | `PUT $WS/incidents/{incidentId}/comments/{commentId}?$V` body `{"properties":{"message":"..."}}` | `commentId` = new GUID |
| Run playbook on incident | **C** (tier of the playbook's action) | `POST $WS/incidents/{incidentId}/runPlaybook?$V` body `{"logicAppsResourceId":"<Logic App ARM id>","tenantId":"<guid>"}` → 204 | https://learn.microsoft.com/rest/api/securityinsights/incidents/run-playbook |
| Create/modify analytics rule | C | `PUT $WS/alertRules/{ruleId}?$V` | Prefer detection-as-code (repository + CI) |
| Add watchlist item (e.g. block list consumed by rules/playbooks) | C | `PUT $WS/watchlists/{alias}/watchlistItems/{itemId}?$V` | |
| Delete incident | D | `DELETE $WS/incidents/{incidentId}?$V` | Never from the agent |

Sentinel itself does not isolate hosts or disable users: those happen in **playbooks** (Logic Apps calling
Defender, Entra ID, firewalls) or in the product packs (Defender, Entra). Treat each playbook as the tier of what
it does and record which playbook (ARM id) ran.

## Pagination and limits

- ARM lists return `nextLink`; follow it until absent. `$top` max 1000 for incidents.
- ARM throttling: HTTP 429 with `Retry-After` (seconds).
- Logs query API: results capped (about 500,000 rows / ~64 MB), query timeout ~10 min; HTTP 429 on throttling.
  Aggregate in KQL instead of pulling raw rows.

## Script

`scripts/microsoft_sentinel_api.py` implements: `query`, `incidents`, `incident`, `incident-alerts`,
`incident-entities`, `incident-comments`, `rules`, `watchlists`, `watchlist-items`, and gated writes
`update-incident`, `comment`, `run-playbook` (dry-run unless `--execute --confirm <incidentId>`).
