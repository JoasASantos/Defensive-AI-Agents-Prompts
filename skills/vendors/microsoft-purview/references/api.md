# Microsoft Purview API reference (blue-team subset)

Purview has no single "Purview API" for SOC data. Three official surfaces cover the use cases:
1. **Microsoft Graph security API** (v1.0): DLP alerts (`alerts_v2`), Purview Audit search (`auditLog/queries`), eDiscovery.
2. **Office 365 Management Activity API**: streaming feed of audit and DLP events (`DLP.All` carries matched sensitive info types).
3. **Security & Compliance PowerShell** (no REST): DLP policies and rules (`Get-DlpCompliancePolicy`, `Get-DlpComplianceRule`).

Sources (checked 2026-12):
- Alerts list: https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0
- Alert resource and enums: https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0 ,
  https://learn.microsoft.com/en-us/graph/api/resources/enums-security?view=graph-rest-1.0
- Alert update / comment: https://learn.microsoft.com/en-us/graph/api/security-alert-update?view=graph-rest-1.0 ,
  https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0
- Audit query: https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0
- eDiscovery purge: https://learn.microsoft.com/en-us/graph/api/security-ediscoverysearch-purgedata?view=graph-rest-1.0
- Management Activity API: https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference

## Authentication
Entra app registration, OAuth 2.0 client credentials:
`POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with `grant_type=client_credentials`,
`client_id`, `client_secret` (or certificate), and `scope`:
- Graph: `https://graph.microsoft.com/.default`
- Management Activity API: `https://manage.office.com/.default`

Send `Authorization: Bearer <token>`. Use **two apps**: read (alerts, audit, eDiscovery read, activity feed) and
response (alert updates; purge). Certificates are preferred over secrets in production; the stdlib script
supports secrets or a pre-obtained token (`PURVIEW_ACCESS_TOKEN`).

### Clouds
| Cloud | Login | Graph | Management API |
|---|---|---|---|
| Global | `login.microsoftonline.com` | `graph.microsoft.com` | `manage.office.com` |
| GCC | same as global | same as global | `manage-gcc.office.com` |
| GCC High (L4) | `login.microsoftonline.us` | `graph.microsoft.us` | `manage.office365.us` |
| DoD (L5) | `login.microsoftonline.us` | `dod-graph.microsoft.us` | `manage.protection.apps.mil` |

The Graph **audit query API is global-service only** (not L4/L5/21Vianet, per the doc at check time).
`alerts_v2` and `purgeData` are available in global, L4 and L5.

## Read endpoints (tier R)

| Use | Method + path | Permission (application) | Notes |
|---|---|---|---|
| List alerts | `GET /v1.0/security/alerts_v2` | `SecurityAlert.Read.All` | `$filter` on `assignedTo`, `classification`, `determination`, `createdDateTime`, `lastUpdateDateTime`, `severity`, `serviceSource`, `status`; `$top`, `$skip`, `$count`; `@odata.nextLink` |
| DLP alerts | same, `$filter=serviceSource eq 'dataLossPrevention'` | `SecurityAlert.Read.All` | enum value confirmed (v1.0 and beta) |
| Insider Risk alerts | `TODO-verify` | | No IRM value in the `serviceSource` enum (2026-12). Try `alerts` with client-side `productName` match; otherwise portal only |
| Get alert | `GET /v1.0/security/alerts_v2/{id}` | `SecurityAlert.Read.All` | includes `evidence[]`, `comments[]` |
| Create audit query | `POST /v1.0/security/auditLog/queries` | `AuditLogsQuery.Read.All` or per workload (`AuditLogsQuery-Exchange.Read.All`, `-SharePoint`, `-OneDrive`, `-Entra`, `-Endpoint`, `-CRM`) | body: `displayName`, `filterStartDateTime`, `filterEndDateTime`, `recordTypeFilters[]`, `keywordFilter`, `serviceFilter`, `operationFilters[]`, `userPrincipalNameFilters[]`, `ipAddressFilters[]`, `objectIdFilters[]`, `administrativeUnitIdFilters[]`; returns 201 + `id` |
| Query status | `GET /v1.0/security/auditLog/queries/{id}` | same | `status`: `notStarted`, `running`, `succeeded`, `failed`, `cancelled` |
| Query records | `GET /v1.0/security/auditLog/queries/{id}/records` | same | `@odata.nextLink` paging; each record has `auditData` (workload-specific JSON) |
| eDiscovery cases | `GET /v1.0/security/cases/ediscoveryCases` | `eDiscovery.Read.All` | |
| eDiscovery searches | `GET /v1.0/security/cases/ediscoveryCases/{caseId}/searches` | `eDiscovery.Read.All` | |
| Activity feed: list content | `GET {mgmt}/api/v1.0/{tenant}/activity/feed/subscriptions/content?contentType=DLP.All&startTime=&endTime=&PublisherIdentifier={tenant}` | `ActivityFeed.Read` (+ `ActivityFeed.ReadDlp` for sensitive data in DLP events) | window ≤ 24 h, start ≤ 7 days back; `NextPageUri` header; a subscription must exist (`/subscriptions/start`, up to 12 h before first content) |
| Activity feed: get content | `GET {contentUri}` | same | JSON array of events (CreationTime, Operation, Workload, UserId, ClientIP, ...) |
| Sensitive type names | `GET {mgmt}/api/v1.0/{tenant}/activity/feed/resources/dlpSensitiveTypes` | same | maps SIT GUIDs to names |

Content types: `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, `Audit.General`, `DLP.All`.

DLP policies (no REST API): Security & Compliance PowerShell `Get-DlpCompliancePolicy`, `Get-DlpComplianceRule`,
`Get-DlpSensitiveInformationType`, run by the analyst (manual) or through `purview-dlm-mcp` `run_powershell`
if those cmdlets are on its allowlist (`TODO-verify`).

## Response endpoints

| Action | Tier | Method + path | Permission |
|---|---|---|---|
| Update alert (status, classification, determination, assignedTo, customDetails) | R* | `PATCH /v1.0/security/alerts_v2/{id}` | `SecurityAlert.ReadWrite.All` |
| Comment on alert | R* | `POST /v1.0/security/alerts_v2/{id}/comments` body `{"@odata.type":"microsoft.graph.security.alertComment","comment":"..."}` | `SecurityAlert.ReadWrite.All` |
| Purge search results | **D** | `POST /v1.0/security/cases/ediscoveryCases/{caseId}/searches/{searchId}/purgeData` body `{"purgeType":"recoverable"|"permanentlyDelete","purgeAreas":"mailboxes"|"teamsMessages"}` | `eDiscovery.ReadWrite.All` + user/app in **Organization Management** (Search And Purge role) |

`purgeData` returns `202 Accepted` with a `Location` header pointing to the purge operation; GET it to track status.
Max **100 items per location** per call. Teams messages are permanently deleted whatever `purgeType` says.

Not available through these APIs (portal / PowerShell only): changing DLP policies, Insider Risk case actions,
releasing quarantined DLP endpoint items. Account containment for an insider belongs to the IdP pack
(`microsoft-entra-id`).

## Pagination and limits
- Graph: follow `@odata.nextLink` verbatim. 429 → honour `Retry-After`.
- Audit query API: tenant-level **daily submission and concurrent-query limits** (baseline, higher with more
  eligible licences): https://learn.microsoft.com/en-us/graph/throttling-limits#security-audit-log-query-service-limits .
  Reuse queries (`audit-records <id>`) instead of resubmitting.
- Management Activity API: baseline 2,000 requests/min per tenant; error `AF429` on throttling; always send
  `PublisherIdentifier`. Content blobs expire after 7 days.
- Retention: Audit (Standard) 180 days, Audit (Premium) 1 year by default, up to 10 years with add-on (`TODO-verify`
  for your licence).

## curl examples
```bash
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/$PURVIEW_TENANT_ID/oauth2/v2.0/token" \
  -d grant_type=client_credentials -d client_id="$PURVIEW_CLIENT_ID" --data-urlencode client_secret="$PURVIEW_CLIENT_SECRET" \
  -d scope=https://graph.microsoft.com/.default | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# DLP alerts in the last 7 days
curl -sG "https://graph.microsoft.com/v1.0/security/alerts_v2" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "\$filter=serviceSource eq 'dataLossPrevention' and createdDateTime ge 2026-12-13T00:00:00Z"

# Audit search: inbox rules created by one user
curl -s -X POST "https://graph.microsoft.com/v1.0/security/auditLog/queries" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"displayName":"ir-inboxrules","filterStartDateTime":"2026-12-13T00:00:00Z",
  "filterEndDateTime":"2026-12-20T00:00:00Z","operationFilters":["New-InboxRule","Set-InboxRule"],
  "userPrincipalNameFilters":["jdoe@contoso.com"]}'
curl -s "https://graph.microsoft.com/v1.0/security/auditLog/queries/<id>/records" -H "Authorization: Bearer $TOKEN"

# Tier D (named approver only): purge, recoverable
curl -s -X POST "https://graph.microsoft.com/v1.0/security/cases/ediscoveryCases/<caseId>/searches/<searchId>/purgeData" \
  -H "Authorization: Bearer $PURVIEW_RESPONSE_TOKEN" -H "Content-Type: application/json" \
  -d '{"purgeType":"recoverable","purgeAreas":"mailboxes"}' -i
```
