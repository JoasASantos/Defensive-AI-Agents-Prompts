# SentinelOne API reference (for agents)

**Documentation status (checked 2026-12):** SentinelOne's full API reference is served inside each console at
`https://<console>/api-doc/` and needs a login, so this repo cannot confirm it publicly. This page splits endpoints
into two groups:
- **Confirmed in vendor code:** used by SentinelOne's own open-source MCP server
  (https://github.com/Sentinel-One/purple-mcp: `src/purple_mcp/config.py`, `libs/sdl/sdl_query_client.py`,
  `libs/inventory/client.py`, `libs/alerts/client.py`, `libs/purple_ai/client.py`).
- **`TODO-verify`:** classic REST v2.1 paths seen only in third-party connector docs (Elastic Kibana SentinelOne
  connector, ThreatQ, Fortinet FortiSOAR). Check them in your console's `/api-doc` before use.

## Authentication
- Token: a **Service User** token (Policy & Settings → User Management → Service Users) or a console user's API token.
  Scope it to an Account or Site with the Viewer role for reads.
- Header schemes seen in purple-mcp: `Authorization: Bearer <token>` (Unified Alerts GraphQL, XSPM GraphQL, SDL,
  asset inventory) and `Authorization: ApiToken <token>` (Purple AI GraphQL). Classic REST v2.1 is widely used with
  `ApiToken <token>` (`TODO-verify`).
- Base URL: your console, `https://<tenant>.sentinelone.net` (regional; take it from the browser address bar).
  SDL base defaults to `<console>/sdl` unless you were given a dedicated SDL URL.

## READ endpoints

| Use case | Method + path | Status | Notes |
|---|---|---|---|
| Unified Alerts list/search/get, notes, history | `POST /web/api/v2.1/unifiedalerts/graphql` | confirmed (purple-mcp) | GraphQL `alerts(filters, first, after)` with `edges { node }`, `pageInfo { hasNextPage endCursor }`; `alert(id)` |
| Vulnerabilities (XSPM) | `POST /web/api/v2.1/xspm/findings/vulnerabilities/graphql` | confirmed (purple-mcp) | GraphQL. Query shapes: see purple-mcp `libs/vulnerabilities` |
| Misconfigurations (XSPM) | `POST /web/api/v2.1/xspm/findings/misconfigurations/graphql` | confirmed (purple-mcp) | GraphQL |
| Purple AI | `POST /web/api/v2.1/graphql` | confirmed (purple-mcp) | Natural-language → query |
| Asset inventory | `GET /web/api/v2.1/xdr/assets` and `/web/api/v2.1/xdr/assets/surface/{endpoint\|cloud\|identity\|network_discovery}` | confirmed (purple-mcp) | `?limit=&skip=`; response `data[]` |
| PowerQuery submit | `POST {sdl}/v2/api/queries` | confirmed (purple-mcp) | Body below. Response `id`, `stepsCompleted`, `totalSteps`, `data`; header `X-Dataset-Query-Forward-Tag` |
| PowerQuery poll | `GET {sdl}/v2/api/queries/{id}?lastStepSeen=N` | confirmed (purple-mcp) | Send `X-Dataset-Query-Forward-Tag` back. Done when `stepsCompleted == totalSteps` |
| PowerQuery cleanup | `DELETE {sdl}/v2/api/queries/{id}` | confirmed (purple-mcp) | |
| Threats (legacy EDR detections) | `GET /web/api/v2.1/threats` | `TODO-verify` | Filters such as `resolved`, `createdAt__gte`, `computerName__contains` |
| Agents (endpoints) | `GET /web/api/v2.1/agents` | `TODO-verify` | `computerName__contains`, `networkStatuses`, `isActive` |
| Activities (audit) | `GET /web/api/v2.1/activities` | `TODO-verify` | |
| Deep Visibility (legacy) | `POST /web/api/v2.1/dv/init-query`, `GET /web/api/v2.1/dv/events` | `TODO-verify` | Being superseded by SDL PowerQuery |

PowerQuery body (from purple-mcp):
```json
{"startTime": "<epoch ms>", "endTime": "<epoch ms>", "queryType": "PQ", "queryPriority": "LOW",
 "tenant": true, "pq": {"query": "<powerquery>", "resultType": "TABLE", "frequency": "LOW"}}
```
Use `"tenant": false, "accountIds": [...]` to scope the query to specific accounts. Results: `data.columns[].name` + `data.values[][]`.

```bash
curl -s -X POST "$S1_CONSOLE_URL/web/api/v2.1/unifiedalerts/graphql" \
  -H "Authorization: Bearer $S1_API_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"query($f:[FilterInput!],$n:Int!){alerts(filters:$f,first:$n){edges{node{id name severity status detectedAt asset{name}}} pageInfo{hasNextPage endCursor}}}","variables":{"f":[{"fieldId":"severity","stringIn":{"values":["HIGH","CRITICAL"]}}],"n":50}}'
```

## Pagination and limits
- GraphQL: cursor (`first`, `after` = `pageInfo.endCursor`) until `hasNextPage` is false.
- Asset inventory: `limit` + `skip`.
- Classic REST: `limit` + `cursor` (`pagination.nextCursor`) (`TODO-verify`; the max `limit` is often 1000).
- Rate limits: not published outside `/api-doc`. SDL `queryPriority: LOW` gets more generous limits than `HIGH` (purple-mcp docstring). Back off on HTTP 429 and 5xx.

## RESPONSE endpoints (tier C/D): all `TODO-verify` in `/api-doc`

| Action | Method + path (third-party sources) | Tier | Verify / rollback |
|---|---|---|---|
| Network quarantine (isolate) | `POST /web/api/v2.1/agents/actions/disconnect` with `{"filter": {"ids": ["<agent_id>"]}}` | C | `GET /agents?ids=` → `networkStatus`; rollback `agents/actions/connect` |
| Reconnect | `POST /web/api/v2.1/agents/actions/connect` | C | |
| Mitigate threat | `POST /web/api/v2.1/threats/mitigate/{kill\|quarantine\|un-quarantine\|remediate\|rollback-remediation}` with `{"filter": {"ids": [...]}}` | C (kill, quarantine) / D (remediate, rollback) | Threat `mitigationStatus` |
| Blocklist hash | `POST /web/api/v2.1/restrictions` (`type: black_hash`) | C | Remove with `DELETE /restrictions` |
| Fetch file / RemoteOps scripts | `POST /web/api/v2.1/agents/actions/fetch-files`, `remote-scripts/execute` | R / **D for agents** | Arbitrary scripts: deny by default |
| Exclusions, uninstall, policy changes | various | **deny** | Weakens protection |

The filter object (`{"filter": {...}}`) on action endpoints means an **empty or broad filter can hit the whole account**.
Always pass explicit `ids`, and dry-run with a `GET /agents` using the same filter first.

## Script
`scripts/sentinelone_api.py` (standard library only, not tested against a live tenant, **read-only**): `alerts`,
`alert`, `powerquery`, `assets` (confirmed endpoints) and `rest-get` (generic GET under `/web/api/v2.1/`, for paths
you have checked in `/api-doc`). It implements no response actions, because those endpoints could not be confirmed in
public vendor documentation.
