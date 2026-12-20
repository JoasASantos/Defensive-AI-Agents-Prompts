# Cisco Secure Endpoint API v1 reference (for agents)

Checked 2026-12. Official reference: https://developer.cisco.com/docs/secure-endpoint/ (sections "Secure Endpoint
API v0 / v1": Computer, Computer Activity, Event, Event Type, File List, Group, Policy, Vulnerability, Isolation).
developer.cisco.com timed out from the research environment, so paths below were confirmed through the Cisco
TAC article on isolation (doc 222226) and the open-source Cortex XSOAR `CiscoAMP` integration, which calls the same
official API. Re-check anything marked `TODO-verify`. Script: `../scripts/cisco_secure_endpoint_api.py`.

## Auth

- Console → **Administration → API Credentials → New API Credential**: choose **Read-only** or **Read & Write**.
- HTTP **Basic** auth: username = 3rd-party API client ID, password = API key.
- v3 API (Cisco Security Cloud OAuth) exists for newer resources; not used here (`TODO-verify`).

```bash
export SE_API_HOST=api.amp.cisco.com SE_CLIENT_ID=... SE_API_KEY=...
curl -s -u "$SE_CLIENT_ID:$SE_API_KEY" "https://$SE_API_HOST/v1/version"
```

## Base URLs

| Region | Host |
|---|---|
| North America | `https://api.amp.cisco.com/v1` |
| Europe | `https://api.eu.amp.cisco.com/v1` |
| Asia Pacific, Japan, China | `https://api.apjc.amp.cisco.com/v1` |

## Read endpoints (tier R)

| Use case | Method + path | Key params |
|---|---|---|
| List / search computers | `GET /v1/computers` | `hostname[]`, `internal_ip`, `external_ip`, `group_guid[]`, `limit`, `offset` |
| Computer details | `GET /v1/computers/{connector_guid}` | |
| Device trajectory | `GET /v1/computers/{connector_guid}/trajectory` | `q` (IP, SHA-256, filename, URL), `limit` |
| IOC activity across the fleet | `GET /v1/computers/activity` | `q` (IP, hostname, SHA-256, filename, URL), `limit`, `offset` |
| User activity | `GET /v1/computers/user_activity` | `q` (username) |
| Computer vulnerabilities | `GET /v1/computers/{connector_guid}/vulnerabilities` | |
| Events | `GET /v1/events` | `connector_guid[]`, `event_type[]`, `detection_sha256`, `application_sha256`, `group_guid[]`, `start_date`, `limit`, `offset` |
| Event types | `GET /v1/event_types` | |
| Isolation state | `GET /v1/computers/{connector_guid}/isolation` | |
| Isolation available? | `OPTIONS /v1/computers/{connector_guid}/isolation` | |
| File lists | `GET /v1/file_lists/simple_custom_detections`, `GET /v1/file_lists/application_blocking` | |
| File list items | `GET /v1/file_lists/{file_list_guid}/files`, `GET .../files/{sha256}` | |
| Groups, policies | `GET /v1/groups`, `GET /v1/groups/{guid}`, `GET /v1/policies`, `GET /v1/policies/{guid}` | |
| Org vulnerabilities | `GET /v1/vulnerabilities`, `GET /v1/vulnerabilities/{sha256}/computers` | |
| Indicators (Cognitive/IOC) | `GET /v1/indicators`, `GET /v1/indicators/{guid}` | |
| App trajectory (mobile) | `GET /v1/app_trajectory/queries` | |

```bash
curl -s -u "$SE_CLIENT_ID:$SE_API_KEY" "https://$SE_API_HOST/v1/computers?hostname[]=WS-0142"
curl -s -u "$SE_CLIENT_ID:$SE_API_KEY" "https://$SE_API_HOST/v1/computers/activity?q=<sha256>&limit=500"
curl -s -u "$SE_CLIENT_ID:$SE_API_KEY" "https://$SE_API_HOST/v1/events?connector_guid[]=<guid>&start_date=2026-12-01T00:00:00+00:00"
```

## Response endpoints (tier C/D: approval and a Read & Write credential)

| Action | Tier | Method + path | Notes |
|---|---|---|---|
| Start isolation | C | `PUT /v1/computers/{connector_guid}/isolation` | No body required; optional `comment`/`unlock_code` fields `TODO-verify`. Response holds the unlock code: store it in the ticket, not in chat |
| Stop isolation | C | `DELETE /v1/computers/{connector_guid}/isolation` | |
| Add hash to a file list (block / custom detection) | C | `POST /v1/file_lists/{file_list_guid}/files/{sha256}` | body `{"description": "..."}` |
| Remove hash from a file list (rollback) | C | `DELETE /v1/file_lists/{file_list_guid}/files/{sha256}` | |
| Move computer to another group (changes policy) | C/D | `PATCH /v1/computers/{connector_guid}` | `{"group_guid": "..."}`; deny for agents |
| Delete computer | D | `DELETE /v1/computers/{connector_guid}` | deny for agents |
| Group create/delete/policy | D | `POST /v1/groups`, `DELETE /v1/groups/{guid}`, `PATCH /v1/groups/{guid}` | deny for agents |

```bash
# Tier C, only after approval, with the read/write credential:
curl -s -X PUT -u "$SE_RW_CLIENT_ID:$SE_RW_API_KEY" "https://$SE_API_HOST/v1/computers/<guid>/isolation"
```

## Pagination and limits

- `limit` / `offset`. Responses carry `metadata.results` (`total`, `current_item_count`, `index`, `items_per_page`) and
  `metadata.links.next`; follow `next` until absent (the script does).
- Rate limit: a fixed number of requests per hour per API client; responses include rate-limit headers and excess
  returns **HTTP 429** (exact number and header names `TODO-verify`; the script honours `Retry-After` and backs off).
- Timestamps: `start_date` is ISO 8601 with offset.

## Cisco XDR (via MCP)
The community MCP server wraps XDR APIs (incidents, investigate/enrich, response, casebooks, workflows); see
`integrations/cisco-secure-endpoint/README.md` for tool names. Direct XDR API docs: https://developer.cisco.com/docs/cisco-xdr/
(`TODO-verify` endpoints before scripting them).
