# Sumo Logic (Log Analytics + Cloud SIEM) integration pack

Status: `mcp-official`

## Products covered
- **Sumo Logic log analytics**: log search (Sumo query language), field extraction rules, partitions, monitors/alerts, dashboards.
- **Sumo Logic Cloud SIEM** (formerly CSE): Insights, Signals, Entities, rules (match, threshold, templated),
  match lists, records.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Sumo Logic MCP Server | official (Sumo Logic, GA 2026-07-30) | https://www.sumologic.com/help/docs/dojo-ai/mcp-server/ (endpoint `https://mcp.<deployment>.sumologic.com/mcp`, US1 `https://mcp.sumologic.com/mcp`) | remote HTTP/SSE | OAuth 2.0 (CIMD recommended; or pre-registered client: authorization code or client credentials) | 2026-12 |
| Community servers (e.g. `sumologic-mcp-python` on PyPI, `rajfirke/sumo-logic-mcp`, `greyaperez/mcp-sumologic`) | community | https://pypi.org/project/sumologic-mcp-python/ and glama.ai / lobehub listings | stdio | Access ID/key | 2026-12, not reviewed; prefer the official server |

Endpoints by deployment: US1 `mcp.sumologic.com`, US2 `mcp.us2.sumologic.com`, EU `mcp.eu.sumologic.com`,
DE `mcp.de.sumologic.com`, JP `mcp.jp.sumologic.com`, AU `mcp.au.sumologic.com`, KR `mcp.kr.sumologic.com`,
CA `mcp.ca.sumologic.com`, FED `mcp.fed.sumologic.com` (path `/mcp`). Org subdomain form:
`https://<subdomain>.mcp.<deployment>.sumologic.com/mcp`. **Not supported:** CH (Zurich) and ESC (AWS European
Sovereign Cloud): use the API script there.

Official tool names (from the docs page, with required role capability): `runLogSearch` (runLogSearch),
`alertsSearch`, `alertsReadById` (viewAlerts), `listDashboards`, `getDashboard` (viewLibrary),
`createDashboard`, `updateDashboard` (manageLibrary), `getInsights`, `getAllInsights`, `getInsight` (viewCse),
`updateInsightStatus` (cseManageInsightStatus), `updateInsightAssignee` (cseManageInsightAssignee),
`getRules`, `getRule` (cseViewRules), `createThresholdRule`, `createTemplatedMatchRule` (cseManageRules),
`listCustomFields` (viewFields), `listExtractionRules` (viewFieldExtractionRules), `listPartitions`
(viewPartitions), `mobot_invoke`, `mobot_poll`, `mobot_cancel`, `submit_hitl_feedback` (Mobot AI agent),
`x_amz_bedrock_agentcore_search` (tool discovery). Tools appear only if the user's role has the capability.

## Setup

Admin prerequisites: **Administration > Account > Feature Management > MCP Server access** enabled (default on).
For CIMD clients: **Administration > Account Security Settings > Policies > OAuth Clients > Enable CIMD Clients**.
For a pre-registered client, an Administrator creates the OAuth client.

### Claude Code
CIMD (no client secret):
```bash
claude mcp add --transport http --scope user sumo-logic https://mcp.sumologic.com/mcp
```
Pre-registered client (documented by Sumo Logic):
```bash
claude mcp add --transport http --scope user --client-id "$SUMO_MCP_CLIENT_ID" --client-secret \
  sumo-logic "https://mcp.<deployment>.sumologic.com/mcp"
```
Then `/mcp` inside Claude Code to authenticate. `--scope project` writes `.mcp.json` (see `mcp.json` here).

### OpenCode (`opencode.json`)
```json
{ "mcp": { "sumo-logic": { "type": "remote", "url": "https://mcp.sumologic.com/mcp", "enabled": true } } }
```
OpenCode performs the OAuth flow for remote servers that require it (client support `TODO-verify` for CIMD).

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.sumo-logic]
url = "https://mcp.sumologic.com/mcp"
```
Then `codex mcp login sumo-logic` where supported (`TODO-verify` for your Codex version).

## Least privilege
MCP tools inherit the **role capabilities** of the user who authorizes; create dedicated roles.

| Role | Capabilities | Used for |
|---|---|---|
| `soc-agent-read` | Run Log Search (`runLogSearch`), View Alerts, View Library, View Fields, View Field Extraction Rules, View Partitions, Cloud SIEM view (`viewCse`, `cseViewRules`); search filter scoped to SOC data | tiers R/E |
| `soc-agent-triage` | + `cseManageInsightStatus`, `cseManageInsightAssignee` | R* insight updates |
| `soc-agent-detection` (separate user) | + `cseManageRules`, `manageLibrary` | C: rules, dashboards |
| API script | Access key of a service user in `soc-agent-read`; access keys support a **custom scope**: include "Run Log Search" | read only |

Access keys inherit the creating user's permissions; create them under a dedicated service user, not an admin.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `runLogSearch`; API Search Job `/api/v1/search/jobs` | Dialect: Sumo query language |
| `siem.get_alert` | R | `getInsights`, `getAllInsights`, `getInsight`; monitors: `alertsSearch`, `alertsReadById`; API `/api/sec/v1/insights`, `/signals` | Insight = correlated case; Signal = rule hit |
| `siem.update_alert` | R* | `updateInsightStatus`, `updateInsightAssignee`; API `/insights/{id}/comments` (POST) | Comments via API only |
| `siem.list_rules` | R | `getRules`, `getRule` | |
| `siem.deploy_rule` | C | `createThresholdRule`, `createTemplatedMatchRule` | |
| `asset.lookup` | R | API `/api/sec/v1/entities`, `/entities/{id}` (criticality, tags, inventory) | No MCP tool |
| `case.search` / `case.get` | R | Insights (as above) | |
| `fw.block_indicator` | C | API match lists `POST /api/sec/v1/match-lists/{id}/items` | Only effective if rules/automation consume the list |
| Dashboards (reporting) | R / C | `listDashboards`, `getDashboard` (R); `createDashboard`, `updateDashboard` (C, low risk) | |
| Schema discovery | R | `listCustomFields`, `listExtractionRules`, `listPartitions` | Run before writing queries |
| `edr.*`, `idp.*` containment | C | manual / Cloud SOAR | Not exposed |

## Tier C/D tools exposed (gate or deny)
- `updateInsightStatus`, `updateInsightAssignee` (R*: allowed, but closing an Insight needs a verdict).
- `createThresholdRule`, `createTemplatedMatchRule` (C: new detections, alert volume).
- `createDashboard`, `updateDashboard` (C, low impact; `updateDashboard` can overwrite a shared dashboard).
- `mobot_invoke` (runs Sumo's AI agent with your permissions; treat outputs as untrusted and do not chain actions from it).
- Via API only (not in the script): match list item add/delete, entity criticality/suppression (`PUT /entities/{id}/suppressed`: hides detections, C).

## Gotchas
- **Deployment binding:** OAuth tokens only work on the deployment that issued them; API host must match
  (`api.<dep>.sumologic.com`, US1 `api.sumologic.com`).
- **Rate limits:** 4 API requests/s (240/min) per user, 10 concurrent requests per endpoint per access key,
  200 active search jobs per org; HTTP 429 `rate.limit.exceeded`.
- **Search job results:** max 100K messages per non-aggregate search; `messages`/`records` `limit` max 10,000 per page.
  Legacy Search Job API needs the session **cookies** from the create call (404 otherwise).
- **Data tiers:** Continuous/Frequent/Infrequent/Flex tiers differ in search cost and scope; Infrequent/Flex queries may be billed per scan.
- **Insight `nextPageToken` expires after one minute.**
- **Time zone:** pass ISO 8601 with `Z` or epoch ms; `timeZone` is required by the Search Job API.
