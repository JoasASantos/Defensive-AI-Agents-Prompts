# Microsoft Defender XDR: API reference for agents

Checked 2026-12 against Microsoft Learn. Only endpoints confirmed in official docs are listed; anything else is
marked `TODO-verify`. Script: `scripts/microsoft_defender_xdr_api.py` (stdlib Python, read-only by default).

Two API surfaces:
- **Microsoft Graph Security API** (`https://graph.microsoft.com/v1.0/security/...`): incidents, alerts, Advanced Hunting.
  Overview: https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview
- **Defender for Endpoint API** (`https://api.security.microsoft.com/api/...`): devices, files, indicators, machine
  actions. Index: https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list

## Authentication

OAuth 2.0 client credentials against Entra ID (app registration with **application** permissions + admin consent).
Doc: https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp

| Target | Token scope |
|---|---|
| Graph | `https://graph.microsoft.com/.default` |
| MDE API | `https://api.securitycenter.microsoft.com/.default` (legacy audience still required, even when calling `api.security.microsoft.com`; mismatch gives `403`) |

```bash
# Read token for Graph
curl -s -X POST "https://login.microsoftonline.com/${AZURE_TENANT_ID}/oauth2/v2.0/token" \
  -d grant_type=client_credentials -d client_id="${MDE_READ_CLIENT_ID}" \
  --data-urlencode client_secret="${MDE_READ_CLIENT_SECRET}" \
  -d scope=https://graph.microsoft.com/.default | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])'
```
Tokens last about 1 hour. Prefer certificate credentials or workload identity over secrets in production.

## Base URLs and regions

- Graph global: `https://graph.microsoft.com/v1.0`. Graph security APIs are available in US Gov L4/L5, not in 21Vianet.
- MDE: `https://api.security.microsoft.com`, or a closer regional host: `us.`, `eu.`, `uk.`, `au.`, `swa.`, `ina.`,
  `aea.api.security.microsoft.com`. US Government: see https://learn.microsoft.com/en-us/defender-endpoint/gov#api.

## Read endpoints (tiers R)

| Use case | Request | Permission (application) | Doc |
|---|---|---|---|
| List incidents | `GET /v1.0/security/incidents` (`$filter` on assignedTo, classification, createdDateTime, determination, lastUpdateDateTime, severity, status; `$expand=alerts`; `$top`, `$skip`) | `SecurityIncident.Read.All` | https://learn.microsoft.com/en-us/graph/api/security-list-incidents |
| Get incident | `GET /v1.0/security/incidents/{id}?$expand=alerts` | `SecurityIncident.Read.All` | same family |
| List alerts | `GET /v1.0/security/alerts_v2` (`$filter` on assignedTo, classification, determination, createdDateTime, lastUpdateDateTime, severity, serviceSource, status) | `SecurityAlert.Read.All` | https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2 |
| Get alert (with evidence) | `GET /v1.0/security/alerts_v2/{id}` | `SecurityAlert.Read.All` | same family |
| Advanced Hunting | `POST /v1.0/security/runHuntingQuery` body `{"Query": "<KQL>", "Timespan": "P7D"}` (default 30 days; optional `workspaceId`) | `ThreatHunting.Read.All` | https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery |
| List devices | `GET /api/machines` (`$filter` on computerDnsName, id, lastSeen, healthStatus, riskScore, exposureLevel, osPlatform, machineTags, lastIpAddress, rbacGroupId...; `$top` ≤ 10,000; `$skip`) | `Machine.Read.All` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines |
| Get device | `GET /api/machines/{id}` | `Machine.Read.All` | get-machine-by-id (TODO-verify page name) |
| Logged-on users | `GET /api/machines/{id}/logonusers` | `User.Read.All` (WindowsDefenderATP) | https://learn.microsoft.com/en-us/defender-endpoint/api/get-machine-log-on-users |
| File prevalence | `GET /api/files/{sha1}/stats?lookBackHours=48` (max 720) | `File.Read.All` | https://learn.microsoft.com/en-us/defender-endpoint/api/get-file-statistics |
| Indicators, machine actions, vulnerabilities | `TODO-verify` exact pages (use MCP `ListDefenderIndicators`, `GetDefenderMachineVulnerabilities` meanwhile) | | |
| Legacy hunting | `POST /api/advancedqueries/run` (`AdvancedQuery.Read.All`): **retiring since January 2026**, do not use | | https://learn.microsoft.com/en-us/defender-endpoint/api/run-advanced-query-api |

## Response endpoints (tier C/D: human approval required)

| Action | Capability | Request | Permission | Doc |
|---|---|---|---|---|
| Isolate device | `edr.isolate_host` (C) | `POST /api/machines/{id}/isolate` body `{"Comment": "...", "IsolationType": "Full"\|"Selective"\|"UnManagedDevice"}` → 201 MachineAction | `Machine.Isolate` | https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine |
| Release isolation | `edr.release_host` (C) | `POST /api/machines/{id}/unisolate` body `{"Comment": "..."}` | `Machine.Isolate` | https://learn.microsoft.com/en-us/defender-endpoint/api/unisolate-machine |
| Stop and quarantine file | `edr.quarantine_file` (C) | `POST /api/machines/{id}/StopAndQuarantineFile` body `{"Comment": "...", "Sha1": "..."}` (Windows 10 1703+; not Microsoft-signed files) | `Machine.StopAndQuarantine` | https://learn.microsoft.com/en-us/defender-endpoint/api/stop-and-quarantine-file |
| Investigation package | `edr.collect_artifacts` (R) | `POST /api/machines/{id}/collectInvestigationPackage` body `{"Comment": "..."}` | `Machine.CollectForensics` | https://learn.microsoft.com/en-us/defender-endpoint/api/collect-investigation-package |
| Block IOC | `edr.add_ioc_block` (C) | `POST /api/indicators` body `{indicatorValue, indicatorType (FileSha1/FileMd5/FileSha256/CertificateThumbprint/IpAddress/DomainName/Url), action (Alert/Warn/Block/Audit/BlockAndRemediate/AlertAndBlock/Allowed), title, description, severity, expirationTime, rbacGroupNames, generateAlert}` | `Ti.ReadWrite.All` | https://learn.microsoft.com/en-us/defender-endpoint/api/post-ti-indicator |
| Revoke user sessions | `idp.revoke_sessions` (C) | Graph `POST /v1.0/users/{id\|upn}/revokeSignInSessions` (takes a few minutes) | `User.RevokeSessions.All` | https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions |
| AV scan, restrict code execution, live response, offboard | (C) | `TODO-verify` (documented in MDE API index; not confirmed here) | | |
| Update alert / incident (status, classification, comment) | `siem.update_alert` (R*) | Graph `PATCH /security/alerts_v2/{id}`, `PATCH /security/incidents/{id}` body fields `TODO-verify` | `SecurityAlert.ReadWrite.All`, `SecurityIncident.ReadWrite.All` | |
| Email purge (soft/hard delete) | `email.purge` (D) | `TODO-verify` (use portal Explorer / Advanced Hunting "Take action") | | |

Verify every action: `GET /api/machineactions/{id}` (TODO-verify page) or the device page's Action center; an
isolation is complete when the machine action status is `Succeeded`.

## Pagination

- Graph: follow `@odata.nextLink` until absent.
- MDE `/api/machines`: `$top` (max 10,000) + `$skip`; follow `@odata.nextLink` when present.
- Advanced Hunting returns everything in one response (`schema` + `results`), capped at 100,000 rows / 50 MB:
  page with `summarize`, `top`, or narrower time windows.

## Rate limits

- MDE entity and action APIs: **100 calls/min, 1,500 calls/hour** (per the isolate, machines, file stats, indicator pages).
- Advanced Hunting: 45 calls/min, 1,500/hour, 10 min CPU per hour, 3 h per day, 200 s per query (documented on the
  MDE hunting API page; Graph limits assumed similar, `TODO-verify`).
- `429` = quota by calls or CPU; read the body. The script retries with `Retry-After` or exponential backoff.
- Active custom indicators: 15,000 per tenant.

## curl examples

```bash
# Incidents in the last 24 h (Graph)
curl -s -H "Authorization: Bearer ${GRAPH_TOKEN}" \
  "https://graph.microsoft.com/v1.0/security/incidents?\$filter=createdDateTime%20ge%202026-12-19T00:00:00Z&\$top=50"

# Advanced Hunting
curl -s -X POST -H "Authorization: Bearer ${GRAPH_TOKEN}" -H "Content-Type: application/json" \
  https://graph.microsoft.com/v1.0/security/runHuntingQuery \
  -d '{"Query":"DeviceProcessEvents | where Timestamp > ago(1d) | where FileName =~ \"rundll32.exe\" | take 50"}'

# Device by name (MDE token)
curl -s -H "Authorization: Bearer ${MDE_TOKEN}" \
  "https://api.security.microsoft.com/api/machines?\$filter=computerDnsName%20eq%20'ws-0142.contoso.com'"

# Tier C (only after approval): isolate
curl -s -X POST -H "Authorization: Bearer ${MDE_RESPONSE_TOKEN}" -H "Content-Type: application/json" \
  "https://api.security.microsoft.com/api/machines/${DEVICE_ID}/isolate" \
  -d '{"Comment":"INC-123 approved by <approver>","IsolationType":"Full"}'
```
