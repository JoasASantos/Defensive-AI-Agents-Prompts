# Microsoft Defender for Cloud: API reference

Checked: 2026-12. Only endpoints confirmed in Microsoft Learn REST docs are listed; anything else is `TODO-verify`.

## Auth
- **Azure Resource Manager (ARM)**, OAuth2 client credentials (Entra ID):
  `POST https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token` with
  `grant_type=client_credentials`, `client_id`, `client_secret`, `scope=https://management.azure.com/.default`.
  Or `az account get-access-token --query accessToken -o tsv`, or a managed identity.
- **Log Analytics query API**: same flow with `scope=https://api.loganalytics.io/.default`.
- Header: `Authorization: Bearer <token>`.
- Base URL: `https://management.azure.com` (public cloud). Sovereign clouds (US Gov, China) use different ARM and
  token hosts: `TODO-verify` per cloud.

## Read endpoints (tier R)

| Use case | Method + path | api-version | Doc |
|---|---|---|---|
| List alerts in a subscription | `GET /subscriptions/{sub}/providers/Microsoft.Security/alerts` | 2022-01-01 | https://learn.microsoft.com/rest/api/defenderforcloud/alerts/list |
| Get one alert | `GET {alertResourceId}` (`/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Security/locations/{ascLocation}/alerts/{alertName}`) | 2022-01-01 | https://learn.microsoft.com/rest/api/defenderforcloud/alerts |
| List assessments (recommendations per resource) | `GET /{scope}/providers/Microsoft.Security/assessments` (scope = subscription or management group) | 2020-01-01 | https://learn.microsoft.com/rest/api/defenderforcloud/assessments/list |
| Secure score per initiative | `GET /subscriptions/{sub}/providers/Microsoft.Security/secureScores` | 2020-01-01 | https://learn.microsoft.com/rest/api/defenderforcloud/secure-scores/list |
| Resource Graph query | `POST /providers/Microsoft.ResourceGraph/resources` body `{"subscriptions":[...],"query":"...","options":{"$top":1000,"$skipToken":"..."}}` | 2022-10-01 | https://learn.microsoft.com/rest/api/azureresourcegraph/resourcegraph/resources/resources |
| Activity Log | `GET /subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values?$filter=eventTimestamp ge '...'` | 2015-04-01 | https://learn.microsoft.com/rest/api/monitor/activity-logs/list |
| Log Analytics KQL | `POST https://api.loganalytics.io/v1/workspaces/{workspaceId}/query` body `{"query":"...","timespan":"P1D"}` | n/a | https://learn.microsoft.com/rest/api/loganalytics/dataaccess/query/execute |
| Sub-assessments (vuln findings per image/VM) | `GET /{scope}/providers/Microsoft.Security/assessments/{assessmentName}/subAssessments` | TODO-verify | https://learn.microsoft.com/rest/api/defenderforcloud/sub-assessments (prefer ARG `securityresources`) |

Alert properties of note (confirmed in the Alerts schema): `alertDisplayName`, `alertType`, `severity`
(Informational/Low/Medium/High), `status` (Active/InProgress/Resolved/Dismissed), `compromisedEntity`, `entities[]`,
`extendedProperties`, `intent`, `techniques`, `subTechniques`, `resourceIdentifiers[]`, `startTimeUtc`,
`timeGeneratedUtc`, `remediationSteps`, `alertUri`, `correlationKey`, `isIncident`, `productName`.

## Alert state (tier R*)
`POST {alertResourceId}/{action}?api-version=2022-01-01` where `{action}` is `dismiss`, `resolve`, `activate` or
`inProgress` (subscription-level and resource-group-level variants). Doc:
https://learn.microsoft.com/rest/api/defenderforcloud/alerts (operations "Update ... State To Dismiss/Resolve/Activate/In Progress").
Requires **Security Admin**.

## Response actions (tier C/D): outside MDC itself
MDC has no "isolate" endpoint; containment uses the resource provider APIs. Run only after approval.

| Action | Tier | API | Doc |
|---|---|---|---|
| Request JIT access / lock management ports | C | `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Security/locations/{ascLocation}/jitNetworkAccessPolicies/{policy}/initiate` (api-version 2020-01-01) | https://learn.microsoft.com/rest/api/defenderforcloud/jit-network-access-policies |
| Quarantine a VM/NIC with an NSG deny rule | C | `PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/networkSecurityGroups/{nsg}/securityRules/{rule}` (api-version TODO-verify, e.g. latest Network API) | https://learn.microsoft.com/rest/api/virtualnetwork/security-rules/create-or-update |
| Forensic disk snapshot | R* | `PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/snapshots/{name}` body `creationData.createOption=Copy`, `sourceResourceId={diskId}` | https://learn.microsoft.com/rest/api/compute/snapshots/create-or-update |
| Revoke a user's sessions / disable user | C | Microsoft Graph (identity pack), not ARM | - |
| Regenerate storage account keys | D (breaks consumers) | `POST .../Microsoft.Storage/storageAccounts/{name}/regenerateKey` | https://learn.microsoft.com/rest/api/storagerp/storage-accounts/regenerate-key |
| Delete resource | D | manual only | - |

The script implements only `set-alert-state` (dry-run unless `--execute --confirm <alertName>`). Containment stays manual
or goes through your SOAR with approval.

## Pagination
- ARM lists: follow `nextLink` until absent.
- Resource Graph: `$top` up to 1000 per page; send the returned `$skipToken` in `options` for the next page.
- Log Analytics: no paging; bound with `| take` / `timespan`. Results are capped (TODO-verify current row/size limit).

## Rate limits
- ARM throttles per principal and returns **HTTP 429** with `Retry-After`. Back off and retry.
- Resource Graph has a separate per-user quota, reported in `x-ms-user-quota-remaining` and
  `x-ms-user-quota-resets-after`.
- The script retries 429/503/504 with `Retry-After` or exponential backoff (max 6 attempts).

## curl examples
```bash
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token" \
  -d grant_type=client_credentials -d client_id="${AZURE_CLIENT_ID}" -d client_secret="${AZURE_CLIENT_SECRET}" \
  -d scope=https://management.azure.com/.default | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# Alerts
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://management.azure.com/subscriptions/${AZURE_SUBSCRIPTION_ID}/providers/Microsoft.Security/alerts?api-version=2022-01-01"

# Unhealthy high-severity assessments via Resource Graph
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" \
  -d '{"subscriptions":["'"${AZURE_SUBSCRIPTION_ID}"'"],"query":"securityresources | where type == \"microsoft.security/assessments\" | where properties.status.code == \"Unhealthy\" and properties.metadata.severity == \"High\" | project id, name=properties.displayName, resourceId=properties.resourceDetails.Id | take 100"}'
```
