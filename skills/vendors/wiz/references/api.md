# Wiz API reference (GraphQL)

Checked: 2026-12. The official Wiz API reference (`https://docs.wiz.io/`, "Wiz API") requires a customer login,
so it could not be read for this pack. What is listed as **confirmed** below was verified in public open-source
clients that call the live API:
- `cartography-cncf/cartography`, `cartography/intel/wiz/api.py`, `issues.py`, `findings.py`
  (https://github.com/cartography-cncf/cartography/tree/master/cartography/intel/wiz)
- TruffleHog's Wiz detector (`pkg/detectors/wiz/wiz.go`) uses the same token URL.
Everything else is `TODO-verify`: check it in your tenant docs before relying on it.

## Auth: OAuth 2.0 client credentials (confirmed)
1. Create a service account in Wiz (**Settings > Access Management > Service Accounts**), type "Custom
   Integration (GraphQL API)", with read scopes only (see below). Restrict it to Projects if possible.
2. Exchange for a bearer token:
```bash
curl -s -X POST https://auth.app.wiz.io/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode audience=wiz-api \
  --data-urlencode "client_id=${WIZ_CLIENT_ID}" \
  --data-urlencode "client_secret=${WIZ_CLIENT_SECRET}"
```
   Response: `{"access_token": "...", "expires_in": ...}`. Older tenants may use a different auth host
   (`TODO-verify` in Tenant Info).
3. Call the API: `POST ${WIZ_API_URL}` with `Authorization: Bearer <token>`, JSON body `{"query": ..., "variables": ...}`.

## Base URLs
- GraphQL: `https://api.<data-center>.app.wiz.io/graphql` (e.g. `us17`, `eu1`, `us-gov`: `TODO-verify` gov host).
  Find the data center in **User settings > Tenant Info** ("Data Centers and Regions").
- MCP server (separate): `https://mcp.app.wiz.io`.

## Read operations
| Use case | Operation | Status |
|---|---|---|
| Issues (posture, toxic combinations, threats) | `query { issuesV2(filterBy: IssueFilters, first, after, orderBy) }` filters `status`, `severity`, `type`, `statusChangedAt.after` | confirmed (cartography) |
| Vulnerability findings | `query { vulnerabilityFindings(filterBy: VulnerabilityFindingFilters, first, after, orderBy) }` | confirmed (cartography) |
| Security Graph search / inventory / CIEM | `graphSearch(query: GraphEntityQueryInput, first, after, projectId)` | `TODO-verify` |
| Cloud resources inventory | `cloudResources(filterBy, first, after)` | `TODO-verify` |
| Wiz Defend detections | `detections(filterBy, first, after)` | `TODO-verify` |
| Cloud events | `cloudEvents(filterBy, first, after)` | `TODO-verify` |
| Configuration findings | `configurationFindings(filterBy, first, after)` | `TODO-verify` |

### Example: open critical Issues
```bash
TOKEN=$(curl -s -X POST https://auth.app.wiz.io/oauth/token \
  --data-urlencode grant_type=client_credentials --data-urlencode audience=wiz-api \
  --data-urlencode "client_id=${WIZ_CLIENT_ID}" --data-urlencode "client_secret=${WIZ_CLIENT_SECRET}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s -X POST "${WIZ_API_URL}" -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' \
  -d '{"query":"query($f:IssueFilters,$n:Int,$a:String){issuesV2(filterBy:$f,first:$n,after:$a){nodes{id severity status type createdAt entitySnapshot{name providerId}} pageInfo{hasNextPage endCursor}}}",
       "variables":{"n":100,"f":{"status":["OPEN"],"severity":["CRITICAL"]}}}'
```

## Response / state-changing operations (tier noted)
| Action | Operation | Tier | Status |
|---|---|---|---|
| Change Issue status / add note | `mutation updateIssue(input: {id, patch: {status, note, resolutionReason}})` | R* | `TODO-verify` |
| Create ignore rule (accept risk) | `mutation createIgnoreRule` | C (hides future findings) | `TODO-verify` |
| Trigger remediation / automation action | Automation rules, Remediation & Response actions | C/D | `TODO-verify`; not exposed in the script |
Cloud containment (disable key, deny policy, isolate VM) is **not** a Wiz API action: use the provider pack.

## Pagination
Relay-style cursors: `first` (page size, keep ≤ 500; cartography uses 100) and `after` = `pageInfo.endCursor`
while `pageInfo.hasNextPage` is true.

## Rate limits
Per service account, per second (exact numbers `TODO-verify`). HTTP 429 and 5xx: back off and retry (cartography
retries 429/500/502/503/504 with `Retry-After` honoured). GraphQL errors return HTTP 200 with an `errors` array:
treat that as a failure.

## Scopes (service account)
Read: `read:issues`, `read:vulnerabilities`, `read:resources`, `read:detections`, `read:cloud_events`,
`read:projects` (names `TODO-verify` in the service-account UI). Response: `update:issues` and any automation
scopes on a **separate** service account.

## Script
`scripts/wiz_api.py`: read-only, stdlib only. Subcommands: `issues`, `threats`, `vulns`, `graph` (`TODO-verify`
schema), `raw` (any read-only query; documents containing `mutation` are refused).
