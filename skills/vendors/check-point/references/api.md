# Check Point API reference (for agents)

Sources (checked 2026-12):
- Management API reference: https://sc1.checkpoint.com/documents/latest/APIs/index.html (JavaScript-rendered;
  command list under "Web Services").
- Official Python SDK, used to confirm login, session header, paging and task polling:
  https://github.com/CheckPointSW/cp_mgmt_api_python_sdk (`cpapi/mgmt_api.py`).
- Official MCP servers' source (confirms the commands they call, e.g. `show-logs` with `new-query` / `query-id`,
  and the Reputation Service URLs): https://github.com/CheckPointSW/mcp-servers (commit 29e3595).

Anything not confirmed in those sources is marked `TODO-verify`.

## Management Web API

### Base URL
- On-prem Security Management / MDS: `https://<mgmt-host>:<port>/web_api/<command>` (port 443 by default;
  older installs may use a custom port). A version can be pinned: `/web_api/v1.9/<command>` (`TODO-verify` the
  versions your server supports with `show-api-versions`).
- Smart-1 Cloud: the tenant's **Web-API URL** (Settings → API & SmartConsole), which already ends in `/web_api`.

Every call is `POST` with a JSON body (`{}` when there are no parameters).

### Authentication (session ID)

```bash
SID=$(curl -s -X POST "$CHKP_MGMT_URL/login" -H "Content-Type: application/json" \
  -d "{\"api-key\": \"$CHKP_API_KEY\", \"read-only\": true}" | python3 -c 'import json,sys;print(json.load(sys.stdin)["sid"])')
# ...calls with header X-chkp-sid: $SID ...
curl -s -X POST "$CHKP_MGMT_URL/logout" -H "X-chkp-sid: $SID" -H "Content-Type: application/json" -d '{}'
```

- Login body: `{"api-key": "..."}` or `{"user": "...", "password": "..."}`; optional `"read-only": true` (no write
  locks), `"domain": "<name>"` (MDS), `"session-name"`, `"session-timeout"` (`TODO-verify` limits).
- Response contains `sid`, `api-server-version`, `session-timeout`. Send `X-chkp-sid: <sid>` on every call.
- Always `logout`. Writes require `publish` (and `discard` to abandon).

### Read endpoints (tier R)

| Use case | Command (`POST /web_api/<command>`) | Notes |
|---|---|---|
| Access rulebase | `show-access-rulebase` `{"name": "<layer>", "limit": 100, "offset": 0, "details-level": "standard", "use-object-dictionary": true}` | `filter` searches rules by text/IP; returns `rulebase` + `objects-dictionary` |
| One access rule | `show-access-rule` `{"layer": "<layer>", "uid"|"name"|"rule-number": ...}` | |
| Layers / packages | `show-access-layers`, `show-packages` | |
| NAT rulebase | `show-nat-rulebase` `{"package": "<pkg>"}` | |
| Objects by text / type | `show-objects` `{"filter": "10.1.2.3", "type": "host", "limit": 50}` | `type`: host, network, address-range, group, service-tcp... |
| One object | `show-object` `{"uid": "..."}`; typed: `show-host`, `show-group`, `show-network` | |
| Where an object is used | `where-used` `{"name": "<object>"}` | Pre-check before changing a group |
| Gateways and servers | `show-gateways-and-servers` | Installed policy per gateway |
| Logs | `show-logs` `{"new-query": {"filter": "...", "time-frame": "last-24-hours", "max-logs-per-request": 100, "type": "logs"}}` | Returns `logs[]` and `query-id`; next page: `show-logs {"query-id": "..."}`. `type: "audit"` for admin audit. `time-frame: "custom"` + `custom-start` / `custom-end` (ISO 8601) |
| Threat indicators | `show-threat-indicators`, `show-threat-indicator` | |
| IPS protections | `show-threat-protections` `{"filter": "CVE-2024-3400"}` | |
| Async task status | `show-task` `{"task-id": "...", "details-level": "full"}` | For `publish`, `install-policy` |
| Sessions | `show-sessions` | Find stale sessions holding locks |

### Response commands (tier C: human approval required)

| Action | Capability | Commands | Rollback |
|---|---|---|---|
| Block an IP via a block group | `fw.block_indicator` | `add-host {"name": "blk_<ip>", "ip-address": "<ip>", "comments": "<case>", "tags": ["ai-block"]}` → `set-group {"name": "AI_Blocklist", "members": {"add": "blk_<ip>"}}` → `publish` → `install-policy {"policy-package": "<pkg>", "access": true, "targets": ["<gw>"]}` | `set-group ... {"members": {"remove": ...}}` → publish → install |
| Threat indicator (IOC) | `fw.block_indicator` | `add-threat-indicator` with `observables` (`TODO-verify` body fields in your API version) → `publish` (Threat Prevention policy install `TODO-verify`) | `delete-threat-indicator` |
| Change a rule | `fw.change_rule` | `set-access-rule {"layer": "...", "uid": "...", "enabled": false}` → `publish` → `install-policy` | Revert the field; publish; install |
| Abandon changes | — | `discard` | — |

Prerequisite for the block-group pattern: an access rule near the top that drops `AI_Blocklist` as source and
destination, created once by the firewall team. This keeps agent changes to a single group.

### Pagination
- `show-*` list commands: `limit` (max 500) + `offset`; the response has `from`, `to`, `total`. Loop until
  `to >= total` (SDK `api_query` does the same).
- `show-logs`: `max-logs-per-request` 1–100, then follow `query-id` until no logs are returned.

### Rate limits and async
- No public rate-limit figures for the Management API (`TODO-verify`). Treat HTTP 429/503 as back-off signals.
- `publish`, `install-policy`, `run-script` return `task-id`; poll `show-task` until `status` is `succeeded`
  (or `failed`).

### curl examples

```bash
H=(-H "Content-Type: application/json" -H "X-chkp-sid: $SID")
# Logs: drops from one source in the last 24 h
curl -s -X POST "$CHKP_MGMT_URL/show-logs" "${H[@]}" \
  -d '{"new-query": {"filter": "src:10.1.2.3 AND action:Drop", "time-frame": "last-24-hours", "max-logs-per-request": 100}}'
# Rules matching an IP
curl -s -X POST "$CHKP_MGMT_URL/show-access-rulebase" "${H[@]}" \
  -d '{"name": "Network", "filter": "10.1.2.3", "limit": 50, "use-object-dictionary": true}'
# Tier C (ONLY after approval, response admin): add to block group, publish, install
curl -s -X POST "$CHKP_MGMT_URL/add-host" "${H[@]}" -d '{"name": "blk_203.0.113.7", "ip-address": "203.0.113.7", "comments": "CASE-123"}'
curl -s -X POST "$CHKP_MGMT_URL/set-group" "${H[@]}" -d '{"name": "AI_Blocklist", "members": {"add": "blk_203.0.113.7"}}'
curl -s -X POST "$CHKP_MGMT_URL/publish" "${H[@]}" -d '{}'
curl -s -X POST "$CHKP_MGMT_URL/install-policy" "${H[@]}" -d '{"policy-package": "Standard", "access": true, "targets": ["gw-01"]}'
```

## ThreatCloud Reputation Service (tier E)

From the official MCP server source (`reputation-service/src/lib/reputation-client.ts`):
1. Token: `GET https://rep.checkpoint.com/rep-auth/service/v1.0/request` with header `Client-Key: <API key>`; body is the token string.
2. Query: `POST https://rep.checkpoint.com/{url|ip|file}-rep/service/v3.0/query?resource=<value>` with headers
   `Client-Key`, `token`, body `{"request": [{"resource": "<value>"}]}`. Response `response[0].risk`,
   `response[0].reputation.classification`.

## Infinity Portal APIs (Harmony Endpoint, Infinity Events, Harmony Email)

Infinity Portal services authenticate with an API key (Client ID + Secret Key) created in Infinity Portal →
Global Settings → API Keys, exchanged for a bearer token at a regional gateway. Exact paths for Harmony
Endpoint isolation and Infinity Events queries are documented in gated/JS-rendered portals: `TODO-verify`.
Use the official `@chkp/harmony-email-mcp` for email (it implements quarantine with a dry run + confirm flow).

## Script

`scripts/check_point_api.py` wraps login (read-only by default), `show-logs` (with `query-id` paging),
`show-access-rulebase`, `show-objects`, `where-used`, `show-gateways-and-servers`, `show-threat-protections`,
and one gated response action `block-ip` (add-host + set-group + publish, optional install) that only runs with
`--execute --confirm <ip>`. Standard library only; not tested against a live server.
