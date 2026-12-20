# Cisco Secure Firewall (FMC / cdFMC / FDM) and Cisco Umbrella API reference (for agents)

Sources (checked 2026-12):
- FMC token flow: https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/215918-how-to-generate-authentication-token-for.html
  and Cisco Learning "FMC REST token authentication" (30-minute token, three refreshes, `/auth/refreshtoken`).
- FMC REST introduction (filter/offset/limit/expanded, domain UUID, `devicerecords` path):
  https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-management-center/221075-secure-firewall-rest-api-introduction.html
- FMC API paths cross-checked in Cisco DevNet code (CiscoFMC-MCP-server-community `sfw_mcp_fmc/fmc/client.py`)
  and the Security Cloud Control Firewall Manager API reference (dynamic object mappings):
  https://developer.cisco.com/docs/cisco-security-cloud-control-firewall-manager/
- Version-specific details: the FMC REST API Quick Start Guide for your version, and the on-box API Explorer at
  `https://<fmc>/api/api-explorer`.
- Umbrella: https://developer.cisco.com/docs/cloud-security/ (Reporting overview, OAuth scopes, rate limits,
  Destination Lists overview).

Anything not confirmed in those sources is marked `TODO-verify`.

## 1. FMC (on-prem) authentication

```bash
# Basic auth, empty body; tokens come back in RESPONSE HEADERS
curl -sk -i -X POST "$FMC_BASE_URL/api/fmc_platform/v1/auth/generatetoken" -u "$FMC_USERNAME:$FMC_PASSWORD" \
  | grep -iE '^(x-auth-access-token|x-auth-refresh-token|domain_uuid):'
```

- Send `X-auth-access-token: <token>` on every call. Access token valid 30 minutes; refresh up to three times with
  `POST /api/fmc_platform/v1/auth/refreshtoken` (headers `X-auth-access-token` + `X-auth-refresh-token`).
- Domain UUID: from the `DOMAIN_UUID` response header or `GET /api/fmc_platform/v1/info/domain` (`items[].uuid`).
  Config paths are `/api/fmc_config/v1/domain/{domainUUID}/...`.
- Use a dedicated API user: a second login with the same user ends the first session.
- Use `-k` only in labs; otherwise trust the FMC CA.

### cdFMC (Security Cloud Control)

Base `https://api.<region>.security.cisco.com/firewall` (`us`, `eu`, `apj`, `au`, `in`) with
`Authorization: Bearer $SCC_API_TOKEN` (API-only user token from Security Cloud Control). The cdFMC config paths
mirror `/api/fmc_config/v1/domain/{domainUUID}/...` (`TODO-verify` the exact prefix per region in the SCC
Firewall Manager API reference).

## 2. FMC read endpoints (tier R)

| Use case | Method + path (under `/api/fmc_config/v1/domain/{domainUUID}`) | Notes |
|---|---|---|
| Managed devices (FTDs) | `GET /devices/devicerecords?expanded=true` | Name, model, version, health, access policy |
| Access policies | `GET /policy/accesspolicies` | |
| Access rules of a policy | `GET /policy/accesspolicies/{policyId}/accessrules?expanded=true` | Action, zones, networks, ports, users, logging |
| One rule | `GET /policy/accesspolicies/{policyId}/accessrules/{ruleId}` | |
| Policy assignments (device → policy) | `GET /assignment/policyassignments` | `TODO-verify` on cdFMC |
| Host / network / group objects | `GET /object/hosts`, `GET /object/networks`, `GET /object/networkgroups` (`?filter=nameOrValue:<x>`) | `filter` syntax per object type: `TODO-verify` |
| FQDN / URL objects | `GET /object/fqdns`, `GET /object/urls` | |
| Dynamic objects | `GET /object/dynamicobjects`, `GET /object/dynamicobjects/{objectId}/mappings` | FMC 7.0+ |
| Deployable devices (pending changes) | `GET /deployment/deployabledevices?expanded=true` | |
| Audit log | `GET /api/fmc_platform/v1/domain/{domainUUID}/audit/auditrecords` | `TODO-verify` path per version |

**Events:** connection, intrusion, file and malware events are not in the FMC REST config API. Get them from the SIEM
fed by eStreamer, syslog or Security Analytics and Logging (manual / SIEM pack). FTD local CLI is out of scope.

## 3. FMC response endpoints (tier C — human approval required)

| Action | Capability | Method + path | Notes |
|---|---|---|---|
| Add IPs to a SOC block dynamic object | `fw.block_indicator` | `PUT /object/dynamicobjects/{objectId}/mappings?action=add` body `{"mappings": ["203.0.113.10", "198.51.100.0/24"]}` | Requires a pre-built Block rule that references the dynamic object; designed to apply without a full deployment (`TODO-verify` for your version) |
| Remove IPs (rollback) | — | `PUT /object/dynamicobjects/{objectId}/mappings?action=remove` same body | |
| Create / modify a host or network object | `fw.change_rule` | `POST /object/hosts`, `PUT /object/networkgroups/{id}` | Takes effect only after deployment |
| Modify an access rule | `fw.change_rule` | `PUT /policy/accesspolicies/{policyId}/accessrules/{ruleId}` (full object body) | Change window + deployment |
| Deploy | `fw.change_rule` | `POST /deployment/deploymentrequests` body `{"type": "DeploymentRequest", "version": "<epoch>", "forceDeploy": false, "ignoreWarning": true, "deviceList": ["<deviceId>"]}` | Can restart inspection; `TODO-verify` body for your version |

## 4. FDM (single FTD, no FMC)

`POST https://<ftd>/api/fdm/latest/fdm/token` with `{"grant_type": "password", "username": "...", "password": "..."}`
returns a bearer token; objects and rules live under `/api/fdm/latest/object/...` and
`/api/fdm/latest/policy/accesspolicies/{id}/accessrules`, and changes need `POST /api/fdm/latest/operational/deploy`.
All FDM paths are `TODO-verify` against the FDM API Explorer (`https://<ftd>/#/api-explorer`); the script does not
cover FDM.

## 5. Umbrella

**Auth:** `POST https://api.umbrella.com/auth/v2/token`, HTTP Basic `key:secret`, body
`grant_type=client_credentials`; response `access_token`, `expires_in` (3600 s typical). Send
`Authorization: Bearer <token>`. Single global host (no EU host for classic Umbrella). MSP child orgs: add
`X-Umbrella-OrgId: <orgId>` on the token request.

| Use case | Method + path | Scope |
|---|---|---|
| DNS activity | `GET /reports/v2/activity/dns?from=-24hours&to=now&limit=&offset=&domains=&verdict=&identityids=&threats=` | `reports.granularEvents:read` |
| Proxy (SWG) activity | `GET /reports/v2/activity/proxy?...&urls=` | `reports.granularEvents:read` |
| Cloud firewall activity | `GET /reports/v2/activity/firewall` | `reports.granularEvents:read` |
| IP-layer / intrusion / AMP retrospective | `GET /reports/v2/activity/ip`, `/activity/intrusion`, `/activity/amp-retrospective` | `reports.granularEvents:read` |
| All activity | `GET /reports/v2/activity` | `reports.granularEvents:read` |
| Top identities / destinations / threats | `GET /reports/v2/top-identities`, `/top-destinations`, `/top-threats` | `reports.aggregations:read` |
| Destination lists | `GET /policies/v2/destinationlists`, `GET /policies/v2/destinationlists/{id}` | `policies.destinationLists:read` |
| Destinations in a list | `GET /policies/v2/destinationlists/{id}/destinations?page=&limit=` | `policies.destinations:read` |
| Domain categorization (tier E) | `GET /investigate/v2/domains/categorization/{domain}` | `investigate.investigate:read` |
| Roaming computers | `GET /deployments/v2/roamingcomputers` | `deployments.roamingcomputers:read` |

Time parameters `from` / `to` accept epoch milliseconds or relative values such as `-24hours`, `-7days`, `now`.
Filter parameter names (`domains`, `verdict`, `identityids`, `threats`, `urls`) were taken from community server
schemas built from the Cisco OpenAPI spec (`TODO-verify` max `limit`, commonly 5000).

**Response (tier C):**

| Action | Method + path | Scope |
|---|---|---|
| Block a domain/URL | `POST /policies/v2/destinationlists/{id}/destinations` body `[{"destination": "evil.example", "comment": "CASE-123"}]` (max 500 per request) | `policies.destinations:write` |
| Remove (rollback) | `DELETE /policies/v2/destinationlists/{id}/destinations/remove` body `[<destinationId>, ...]` | `policies.destinations:write` |

Use a Block-type list already attached to the right policies. URL destinations are valid only in Block lists, IPv4
only in Allow lists (Umbrella Destination Lists overview): block IPs on the firewall instead.

## Pagination

- FMC: `offset` + `limit` (max 1000), `paging.count`, `paging.pages`, `paging.next[]`. `expanded=true` returns full
  objects but is slower.
- Umbrella reports: `limit` + `offset`; destination lists: `page` + `limit` (`meta.page`, `meta.total`).

## Rate limits

- FMC: commonly 120 requests per minute per user, HTTP 429 when exceeded (`TODO-verify` in your Quick Start Guide);
  limited concurrent connections per user.
- Umbrella: per scope/resource (Policies: 2000/min and 6000/hour per key; Reports vary). HTTP 429 → wait ≥ 1 s and retry.
- The script backs off on 429 automatically.

## curl examples

```bash
# FMC: rules of one policy
curl -sk -H "X-auth-access-token: $FMC_TOKEN" \
  "$FMC_BASE_URL/api/fmc_config/v1/domain/$DOMAIN_UUID/policy/accesspolicies/$POLICY_ID/accessrules?expanded=true&limit=1000"

# Umbrella: blocked DNS for a domain, last 24 h
TOKEN=$(curl -s -u "$UMBRELLA_API_KEY:$UMBRELLA_API_SECRET" -d grant_type=client_credentials \
  https://api.umbrella.com/auth/v2/token | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
curl -s -G https://api.umbrella.com/reports/v2/activity/dns -H "Authorization: Bearer $TOKEN" \
  --data-urlencode from=-24hours --data-urlencode to=now --data-urlencode domains=evil.example --data-urlencode limit=500

# Tier C — FMC dynamic-object block (ONLY after approval)
curl -sk -X PUT -H "X-auth-access-token: $FMC_TOKEN" -H "Content-Type: application/json" \
  "$FMC_BASE_URL/api/fmc_config/v1/domain/$DOMAIN_UUID/object/dynamicobjects/$OBJ_ID/mappings?action=add" \
  -d '{"mappings": ["203.0.113.10"]}'
```

## Script

`scripts/cisco_secure_firewall_api.py` wraps FMC reads (`fmc-devices`, `fmc-policies`, `fmc-rules`,
`fmc-find-rules`, `fmc-objects`, `fmc-pending`), Umbrella reads (`umbrella-dns`, `umbrella-proxy`,
`umbrella-firewall`, `umbrella-lists`, `umbrella-list`, `umbrella-domain`) and two gated response actions
(`fmc-block-ip`, `umbrella-block`) that only run with `--execute --confirm <target>`. Standard library only; not
tested against a live FMC or Umbrella org.
