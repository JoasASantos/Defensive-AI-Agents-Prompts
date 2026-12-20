# Rapid7 InsightIDR integration pack (SIEM / Incident Command)

Status label: **`mcp-official`** (hosted Rapid7 MCP Gateway, read-only; community servers add write tools)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Rapid7 InsightIDR (now sold as
"SIEM (InsightIDR)" on the Rapid7 Command Platform and used by Incident Command). The operating skill is
`skills/vendors/rapid7-insightidr/SKILL.md`; the REST reference is
`skills/vendors/rapid7-insightidr/references/api.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| SIEM (InsightIDR) | Log Search (LEQL), investigations, alerts, users/accounts/assets, community threats |
| Incident Command | AI-native SOC layer on the same InsightIDR deployment (investigations/alerts surface) |
| Insight Agent | Endpoint telemetry (process start, auth) and **asset quarantine** (console / InsightConnect) |
| InsightConnect (SOAR) | Response workflows (quarantine, disable AD account, block): manual/SOAR here |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Rapid7 MCP Gateway (`rapid7-mcp-gateway`) | official (hosted) | https://documentation.rapid7.com/command-platform/mcp-gateway/mcp-overview.htm | remote HTTP, `https://<region>.mcp.rapid7.com/mcp` | OAuth with Command Platform login (CIMD client registration; no API key) | 2026-12 |
| Rapid7 Bulk Export MCP | official (local) | https://github.com/rapid7/rapid7-bulk-export-mcp | local (`TODO-verify`) | `TODO-verify` | 2026-12 — Exposure Management bulk export (vulnerabilities), **not** InsightIDR |
| `Rapid7-InsightIDR-MCP` (jitunicornfx) | community | https://github.com/jitunicornfx/Rapid7-InsightIDR-MCP | stdio (`--stdio`) or streamable HTTP (`/mcp`) | `INSIGHTIDR_API_KEY`, `INSIGHTIDR_REGION` | 2026-12 (MIT, Kotlin/JDK 21, 3 stars, last push 2026-11-16, v0.4.6) |
| `r7-insightidr-mcp` (mupi2k) | community | https://github.com/mupi2k/r7-insightidr-mcp | stdio (FastMCP) | `RAPID7_API_KEY`, `RAPID7_REGION`, `RAPID7_USER_EMAIL` | 2026-12 (MIT, 1 star, last push 2026-11-23) |
| `rapid7-mcp-server` (el95149) | community | https://github.com/el95149/rapid7-mcp-server | stdio (`node mcp-server.js`) | `RAPID7_API_KEY`, `RAPID7_BASE_URL` | 2026-12 (MIT, 6 stars; log-query tools only) |
| `rapid7-mcp` (SecuritahGuy) | community | https://github.com/SecuritahGuy/rapid7-mcp | streamable HTTP (`localhost:8000/mcp`) | `IDR_API_KEY`, `IDR_REGION` (+ InsightVM, Metasploit vars) | 2026-12 (MIT, 6 stars) |
| `rapid7-mcp` (solomonneas) | community | https://github.com/solomonneas/rapid7-mcp | stdio | `RAPID7_API_KEY`, `RAPID7_REGION` | **archived 2026-06-05**: do not use |

Notes:
- **Gateway tool names are not published.** The docs name the downstream servers only: *Log Search (SIEM)* and
  *Investigations and Environmental Health Metrics (SIEM)*. Data access is **read-only**. List tools with `/mcp`
  (Claude Code) or `tools/list`, then replace the `TODO-verify` entries in `capabilities.yaml`.
- Gateway requirements: active SIEM entitlement (otherwise "no tools connected"), SIEM product access for the org,
  client minimums (Claude Code CLI 2.1.333, Codex CLI 0.162.1), one organization per sign-in.
- Gateway limits per org: 1,000 requests/min, 20,000/h, 100 per tool per min; tool input ≤ 1 MB; long-running
  async tool calls are not supported by clients (no MCP task extension).
- **Community servers:** review the code, pin a release/commit, run with a read-only key. jitunicornfx's server
  has the widest coverage (tool names copied from its README) but includes **write and delete tools** and an
  auto-update feature: set `INSIGHTIDR_DISABLE_AUTO_UPDATE=1` and pin the JAR. Community servers are listed as a
  commented alternative in `capabilities.yaml`, not the default mapping.

## Regional endpoints

| Region | MCP Gateway | REST base (`X-Api-Key`) |
|---|---|---|
| us-east-1 | `https://us.mcp.rapid7.com/mcp` | `https://us.api.insight.rapid7.com` |
| us-east-2 | `https://us2.mcp.rapid7.com/mcp` | `https://us2.api.insight.rapid7.com` |
| us-west-2 | `https://us3.mcp.rapid7.com/mcp` | `https://us3.api.insight.rapid7.com` |
| eu-central-1 | `https://eu.mcp.rapid7.com/mcp` | `https://eu.api.insight.rapid7.com` |
| ca-central-1 | `https://ca.mcp.rapid7.com/mcp` | `https://ca.api.insight.rapid7.com` |
| ap-northeast-1 | `https://ap.mcp.rapid7.com/mcp` | `https://ap.api.insight.rapid7.com` |
| ap-southeast-2 | `https://au.mcp.rapid7.com/mcp` | `https://au.api.insight.rapid7.com` |
| ap-south-2 | `https://aps2.mcp.rapid7.com/mcp` | `TODO-verify` |

Find your region in Command Home → Administration → Company Settings → Organization Settings.

## Setup

### Claude Code (official gateway, as documented by Rapid7)
```bash
claude mcp add --transport http rapid7-mcp-gateway https://us.mcp.rapid7.com/mcp
# in a session: /mcp -> rapid7-mcp-gateway -> Authenticate ; verify with: claude mcp list
```
Or copy `mcp.json` (uses `${RAPID7_MCP_URL}`) into `.mcp.json`.

### Codex (as documented by Rapid7)
```bash
codex mcp add rapid7-mcp-gateway --url https://us.mcp.rapid7.com/mcp
# OAuth in the browser; if the token expires: codex mcp login rapid7-mcp-gateway
codex --enable mcp_2026_07_28
```
Equivalent `~/.codex/config.toml`:
```toml
[mcp_servers.rapid7-mcp-gateway]
url = "https://us.mcp.rapid7.com/mcp"
```

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "rapid7-mcp-gateway": { "type": "remote", "url": "{env:RAPID7_MCP_URL}", "enabled": true }
  }
}
```
Then `opencode mcp auth rapid7-mcp-gateway`. (Rapid7 documents Claude, ChatGPT and Codex; OpenCode support for
CIMD registration is `TODO-verify`.)

### Community server (optional, if you need investigation updates through MCP)
```bash
export INSIGHTIDR_API_KEY=... INSIGHTIDR_REGION=us INSIGHTIDR_DISABLE_AUTO_UPDATE=1
claude mcp add insightidr -s project -e INSIGHTIDR_API_KEY='${INSIGHTIDR_API_KEY}' \
  -e INSIGHTIDR_REGION='${INSIGHTIDR_REGION}' -e INSIGHTIDR_DISABLE_AUTO_UPDATE=1 \
  -- java -jar /opt/mcp/rapid7-insightidr-mcp-0.4.6-all.jar --stdio
```

### REST script (no MCP)
```bash
export R7_REGION=us R7_API_KEY=...      # read-only key
python3 skills/vendors/rapid7-insightidr/scripts/rapid7_insightidr_api.py investigations --since 24h --status OPEN
```

## Least privilege

| Use | Credential | Permissions |
|---|---|---|
| Tier R via gateway | Analyst's own Command Platform login (OAuth) | Existing product role; gateway is read-only |
| Tier R via API/community MCP | **User API key** of a Read Only user, or an Organization key restricted to read automation | Investigations/log search read (Organization keys carry admin-level reach: avoid for agents) |
| Tier R* (comments, investigation status/assignee/disposition) | Separate analyst key | SIEM analyst role |
| Tier C (community threat indicators, quarantine via InsightConnect, AD disable) | Separate response key / InsightConnect workflow with approval step | Admin or InsightConnect workflow permissions |

Keys are created in Insight Platform → Administration → API Key Management. Keep read and response keys separate.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | Gateway Log Search tools (`TODO-verify`); api `GET /log_search/query/logs/{logId}` / `/query/logsets/{id}` | LEQL; async (202 + poll) |
| `siem.get_alert` | R | Gateway investigation tools (`TODO-verify`); api `GET /idr/v2/investigations/{id}`, `/alerts`, `/rapid7-product-alerts` | Alerts API `/idr/at/...` `TODO-verify` |
| `siem.update_alert` | R* | api `PATCH /idr/v2/investigations/{id}`, `PUT /idr/v2/investigations/{id}/status/{status}` | Gateway is read-only |
| `siem.list_rules` | R | api Detection Rules API (`TODO-verify`); manual | |
| `case.search` / `case.get` | R | Gateway; api `GET /idr/v2/investigations`, `POST /idr/v2/investigations/_search` | |
| `case.create` / `case.update` / `case.comment` | R* | api `POST /idr/v2/investigations`, `PATCH …/{id}`; comments v1 (`/idr/v1/comments`, `TODO-verify`) | |
| `idp.get_user` / `user.lookup` | R | api `GET /idr/v1/users/{rrn}`, `POST /idr/v1/users/_search` | |
| `idp.signin_logs` | R | `siem.search` on *Asset Authentication* / *Ingress Authentication* log sets | |
| `asset.lookup`, `edr.host_info` | R | api assets search/get (`/idr/v1/assets/_search`, `TODO-verify`) | |
| `edr.search_telemetry`, `edr.process_tree` | R | `siem.search` on *Process Start Events* (rebuild tree by parent), alert process trees `TODO-verify` | |
| `edr.file_prevalence` | R | LEQL `groupby(hostname)` on hash | |
| `fw.traffic_logs`, `proxy.logs`, `dns.logs`, `cloud.audit_logs` | R | `siem.search` on Firewall Activity, Web Proxy Activity, DNS Query, Cloud Service Admin Activity log sets | |
| `ti.lookup` | E | manual / TI pack; community threats hold your IOCs | |
| `edr.isolate_host` / `edr.release_host` | C | manual (Asset page Quarantine toggle / Take Action) or InsightConnect workflow | No confirmed REST endpoint |
| `edr.add_ioc_block` | C | manual / InsightConnect; IDR community threats `POST /idr/v1/customthreats/key/{key}/indicators/add` **detect** but do not block | |
| `idp.disable_user` | C | manual / InsightConnect (AD plugin) | |

## Tier C/D actions exposed by MCP servers
- **Official gateway:** none (read-only, 2026-12).
- **jitunicornfx community server** (gate or deny): `create_investigation`, `update_investigation`,
  `set_investigation_status`, `set_investigation_priority`, `set_investigation_disposition`,
  `assign_investigation`, `bulk_close_investigations`, `remove_alert_from_investigation`, `patch_alert`,
  `patch_alerts`, `investigate_alerts`, `create_comment`, `delete_comment`, `delete_attachment`,
  `upload_attachment`, `create_cloud_webhook`, `update_cloud_webhook`, `delete_cloud_webhook`,
  `replay_cloud_webhook_events`, `create_community_threat`, `add_community_threat_indicators`,
  `replace_community_threat_indicators`, `delete_community_threat`, `add_collector`, `logsearch_delete_log`,
  `logsearch_replace_logset`, `logsearch_delete_logset`, all `logsearch_create_*`, `logsearch_replace_*`,
  `logsearch_update_*`, `logsearch_delete_*` tools (saved queries, variables, metrics, detection rules,
  notifications, targets, labels). Treat `bulk_close_investigations` and every `delete_*` as **tier D**.
- **mupi2k server:** `assign_to_me`, `set_status`, `add_comment`, `close_investigation` (R*; closure needs approval).

## Gotchas
- **Log Search is asynchronous:** a query may return HTTP 202 with `links` (`rel: Self`) to poll; poll at least
  every 20 s or the query expires (404). Paginated results add `rel: Next`. Times `from`/`to` are epoch **ms**.
- LEQL clause order is fixed: `select() where() groupby() calculate() having() sort() limit() timeslice()`.
- Statistical queries (`calculate`, `groupby`) cannot be paginated.
- Log Search may be served from `https://<region>.api.insight.rapid7.com/log_search/...` (used by Rapid7's blog
  and XSOAR) or `https://<region>.rest.logs.insight.rapid7.com` (Log Search spec servers).
- Investigations v1 vs v2: use v2 (`/idr/v2/investigations`) for search, alerts and updates; v1 remains for
  bulk close and legacy calls.
- Asset quarantine is an Insight Agent capability driven from the console or InsightConnect, not a confirmed
  InsightIDR REST endpoint.
- API rate limits are not published on the pages checked (`TODO-verify`); the script backs off on 429 using
  `Retry-After` / `X-RateLimit-Reset`.

Sources (checked 2026-12): Rapid7 MCP Gateway docs (link above); Rapid7 blog "AI: make your security data work
for AI tools" (2026-12-10); https://docs.rapid7.com/insightidr/insightidr-rest-api/ ;
https://docs.rapid7.com/insight/api-overview/ ; Rapid7 Log Search API blog (2020-01-27); Cortex XSOAR
Rapid7_InsightIDR integration source; community repositories above.
