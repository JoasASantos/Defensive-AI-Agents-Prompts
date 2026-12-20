# Wazuh API reference (checked: 2026-12)

Sources:
- Manager API reference: https://documentation.wazuh.com/current/user-manual/api/reference.html
- OpenAPI spec used to confirm paths and parameters (v4.14.0):
  https://raw.githubusercontent.com/wazuh/wazuh/v4.14.0/api/api/spec/spec.yaml
- RBAC: https://documentation.wazuh.com/current/user-manual/api/rbac/index.html
- Vulnerability state in the indexer: https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/state-vulnerabilities.html
- Wazuh 5.0.0 release notes: https://documentation.wazuh.com/current/release-notes/release-5-0-0.html

Two APIs:

| API | Default URL | Auth | Used for |
|---|---|---|---|
| Manager API | `https://<manager>:55000` | Basic → JWT (`POST /security/user/authenticate`), then `Authorization: Bearer <jwt>` | Agents, inventory, FIM, SCA, rules, lists, active response |
| Indexer (OpenSearch) | `https://<indexer>:9200` | HTTP Basic (internal user) | Alerts, archives, vulnerability and other state indices |

Wazuh Cloud exposes the same APIs per environment (TODO-verify the hostnames in your cloud console).

## Auth flow (manager)
```bash
TOKEN=$(curl -s -u "${WAZUH_API_USER}:${WAZUH_API_PASSWORD}" -X POST \
  "${WAZUH_API_URL}/security/user/authenticate?raw=true")
curl -s -H "Authorization: Bearer ${TOKEN}" "${WAZUH_API_URL}/agents?limit=5&pretty=true"
```
JWT lifetime: `auth_token_exp_timeout`, default **900 s** (`PUT /security/config` to change). Re-authenticate on 401.
Without `raw=true` the token is in `data.token`. Revoke all tokens: `PUT /security/user/revoke`.

## RBAC (least privilege)
- Read: built-in `readonly` role (5.0 also adds a default `wazuh-readonly` role mapping). Actions needed:
  `agent:read`, `syscollector:read`, `syscheck:read`, `sca:read`, `rootcheck:read`, `rules:read`, `decoders:read`,
  `lists:read`, `mitre:read`, `manager:read`, `cluster:read`.
- Response (separate user): `active-response:command` on `agent:id:<id>` or `agent:group:<group>` only.
- Rule deployment (separate, rare): `rules:update`, `lists:update`, `manager:restart`/`cluster:restart` for reload.
- Indexer read user: role with `read` on `wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-states-*`.

## Read endpoints (manager API, confirmed in the 4.14 spec)

| Use case | Method + path | Useful params |
|---|---|---|
| Manager info / version | `GET /manager/info`, `GET /` | |
| List agents | `GET /agents` | `agents_list`, `status` (active, pending, never_connected, disconnected), `name`, `ip`, `os.platform`, `group`, `q`, `select`, `sort`, `search`, `offset`, `limit` |
| Agent summary | `GET /agents/summary/status`, `GET /agents/summary/os` | |
| Outdated agents | `GET /agents/outdated` | |
| Agent OS / hardware | `GET /syscollector/{agent_id}/os`, `/hardware` | |
| Processes | `GET /syscollector/{agent_id}/processes` | `pid`, `ppid`, `name`, `euser`, `select` |
| Ports | `GET /syscollector/{agent_id}/ports` | `state` (listening), `protocol`, `process`, `pid` |
| Packages | `GET /syscollector/{agent_id}/packages` | `name`, `vendor`, `version` |
| Network | `GET /syscollector/{agent_id}/netaddr`, `/netiface`, `/netproto` | |
| Users / groups / services / hotfixes | `GET /syscollector/{agent_id}/users`, `/groups`, `/services`, `/hotfixes` | `users`, `groups`, `services`, `browser_extensions` added in 4.13+ (TODO-verify per version) |
| Fleet-wide inventory | `GET /experimental/syscollector/processes`, `/ports`, `/packages`, … | `agents_list` |
| FIM (syscheck) | `GET /syscheck/{agent_id}` | `file` (full path), `type`, `hash` (md5, sha1 or sha256), `summary`, `q` |
| FIM last scan | `GET /syscheck/{agent_id}/last_scan` | |
| SCA policies / checks | `GET /sca/{agent_id}`, `GET /sca/{agent_id}/checks/{policy_id}` | `result` (failed) |
| Rootcheck | `GET /rootcheck/{agent_id}` | |
| Rules | `GET /rules` | `rule_ids`, `level` (e.g. `12-15`), `group`, `mitre`, `pci_dss`, `filename`, `status` |
| Rule files | `GET /rules/files`, `GET /rules/files/{filename}` | `raw=true` |
| Decoders | `GET /decoders` | |
| CDB lists | `GET /lists`, `GET /lists/files/{filename}` | |
| MITRE | `GET /mitre/techniques`, `/tactics`, `/groups`, `/software` | |
| Manager logs | `GET /manager/logs` | `level` (error, warning), `tag`, `search` |
| Cluster health | `GET /cluster/healthcheck`, `GET /cluster/nodes`, `GET /cluster/status` | |
| Stats | `GET /manager/stats`, `/manager/stats/hourly`, `/manager/stats/weekly`, `/manager/stats/remoted` | |
| Rule test (no state change) | `PUT /logtest` | body `{"event": "...", "log_format": "syslog", "location": "..."}` |

Response shape: `{"data": {"affected_items": [...], "total_affected_items": N, "failed_items": [...]}, "error": 0}`.

**Vulnerabilities:** the manager `/vulnerability` endpoints were deprecated in 4.7 and are not in the 4.14 spec.
Query the indexer `wazuh-states-vulnerabilities-*` instead. Wazuh 5.0 adds `PUT /agents/scan/vulnerability` to
trigger an on-demand scan (state-changing but low risk).

## Read endpoints (indexer, OpenSearch)

| Use case | Method + path |
|---|---|
| Search alerts | `POST /wazuh-alerts-4.x-*/_search` (Query DSL; time field `timestamp`) |
| Raw events (if archives enabled) | `POST /wazuh-archives-4.x-*/_search` |
| Vulnerability state | `POST /wazuh-states-vulnerabilities-*/_search` |
| Index list / mapping | `GET /_cat/indices/wazuh-*?format=json`, `GET /<index>/_mapping` |
| Deep paging | `search_after` with a `sort` on `timestamp` + `_id`-like tiebreaker, or PIT (`POST /<index>/_search/point_in_time`, OpenSearch 2.4+) |

On Wazuh 5.0, index names changed ("Updated manager index names to align with the new sync model"): TODO-verify with `_cat/indices`.

## Response endpoints (tier C/D)

| Action | Tier | Method + path | Notes |
|---|---|---|---|
| Run active response | C (D for destructive custom scripts) | `PUT /active-response?agents_list=<ids>` | Body `{"command": "<name or !script>", "arguments": [...], "alert": {"data": {...}}}`. **Omitting `agents_list` targets all agents.** |
| Block IP on agent | C | same, `command: "!firewall-drop"` (Linux) / `"!netsh.exe"` (Windows) / `"!host-deny"`, `alert.data.srcip` | Based on default AR scripts; TODO-verify script names on your agents |
| Disable local account | C | same, `command: "!disable-account"`, `alert.data.dstuser` | Linux agents |
| Restart agents | C | `PUT /agents/restart?agents_list=<ids>` | |
| Upload rule file | C | `PUT /rules/files/{filename}` (`Content-Type: application/octet-stream`, `overwrite=true`) | Then `PUT /manager/analysisd/reload` (or `PUT /cluster/analysisd/reload`) |
| Update CDB list | C | `PUT /lists/files/{filename}` | IOC block via rule on list match |
| Delete FIM DB / agent | D | `DELETE /syscheck/{agent_id}`, `DELETE /agents` | Avoid; destroys evidence |
| Upgrade / delete agents | D | `PUT /agents/upgrade`, `DELETE /agents` | Change-management only |

Verify AR delivery: response `affected_items`/`failed_items` only means "sent to agent". Confirm by searching
`rule.groups: active_response` alerts from the agent, or on the agent `active-responses.log`.

## Pagination and rate limits
- Manager API: `offset` + `limit` (default 500, max 100,000; Wazuh recommends ≤ 500). Loop until
  `offset >= total_affected_items`.
- Rate limit: `max_request_per_minute` (default **300**) per API config; HTTP 429 when exceeded. Back off.
- Long calls: `wait_for_complete=true` disables the 300 s request timeout on heavy endpoints.
- Indexer: `size` ≤ 10,000 per request (`index.max_result_window`); use `search_after` beyond that.

## curl examples
```bash
# Agents (read)
curl -s -H "Authorization: Bearer ${TOKEN}" \
  "${WAZUH_API_URL}/agents?status=active&select=id,name,ip,os.name,lastKeepAlive&limit=500&offset=0"

# Listening ports on agent 003
curl -s -H "Authorization: Bearer ${TOKEN}" "${WAZUH_API_URL}/syscollector/003/ports?state=listening"

# Alerts level >= 10 in the last 24h (indexer)
curl -s -u "${WAZUH_INDEXER_USER}:${WAZUH_INDEXER_PASSWORD}" -H 'Content-Type: application/json' \
  -X POST "${WAZUH_INDEXER_URL}/wazuh-alerts-4.x-*/_search" -d '{
  "size": 100, "sort": [{"timestamp": "desc"}],
  "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": "now-24h"}}},
                                 {"range": {"rule.level": {"gte": 10}}}]}}}'

# TIER C, approval required: block an IP on agent 003 only
curl -s -H "Authorization: Bearer ${RESPONSE_TOKEN}" -H 'Content-Type: application/json' \
  -X PUT "${WAZUH_API_URL}/active-response?agents_list=003" \
  -d '{"command": "!firewall-drop", "arguments": [], "alert": {"data": {"srcip": "203.0.113.7"}}}'
```
