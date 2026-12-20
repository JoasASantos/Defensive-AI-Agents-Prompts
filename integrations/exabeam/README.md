# Exabeam integration pack (New-Scale / Fusion, LogRhythm SIEM)

Status label: **`mcp-official`** (hosted Exabeam MCP server for New-Scale; LogRhythm SIEM is `api`)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Exabeam. The operating
skill is `skills/vendors/exabeam/SKILL.md`; the REST reference is `skills/vendors/exabeam/references/api.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Exabeam New-Scale Security Operations Platform (New-Scale SIEM / Fusion, cloud) | Search (events across the data lake), Threat Center cases and alerts, Context Management tables, correlation rules, Outcomes Navigator |
| Exabeam UEBA / Advanced Analytics (in New-Scale) | Risk-scored entity timelines, behavioural anomalies (via Threat Center timelines and Attack Surface Insights) |
| LogRhythm SIEM (self-hosted, merged with Exabeam in 2024) | Alarms, cases, search tasks, admin lists (REST API on the Platform Manager / API gateway) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Exabeam MCP Server (tenant, hosted by Exabeam) | official | https://docs.exabeam.com/en/new-scale-soc-platform/all/administration-guide/get-started-with-the-new-scale-security-operations-platform/connect-to-exabeam-mcp-server.html | remote HTTP, `https://api.<region>.exabeam.cloud/mcp` | OAuth user-delegated (recommended; login redirect, no secret) **or** API key + secret (application identity) | 2026-12 |
| Exabeam API docs MCP (`exabeam-api-docs`) | official | https://developers.exabeam.com/exabeam/docs/exabeam-mcp-server-for-developers | remote (`https://developers.exabeam.com/mcp`, SSE) | none (public documentation only, no tenant data) | 2026-12 |
| `Exabeam-MCP` (hagoodarzi) | community | https://github.com/hagoodarzi/Exabeam-MCP | stdio (`node exabeam-mcp-server.js`) | `EXABEAM_API_KEY`, `EXABEAM_API_SECRET` | 2026-12 (1 star, last push 2025-08, no license file) |
| LogRhythm community MCP server | community | Mentioned in "What's new in LogRhythm SIEM for October 2026" (exabeam.com blog); repository `TODO-verify` | `TODO-verify` | `TODO-verify` | 2026-12 |

Notes:
- **Tool names of the hosted server are not published.** The Exabeam docs list functions by application
  (Threat Center: search cases, get case details, case/alert threat timelines, create/update cases, create case
  notes, update alerts, threat summaries, related cases, case history; Search: run searches, get results, search
  audit log; Context Management: list tables, get records; Threat Detection Management: list/get correlation
  rules, list analytics rules; Outcomes Navigator: use-case score, MITRE coverage score; Attack Surface Insights:
  search user/device entities, entity details; Platform: list tags). Every mapping below therefore says
  `TODO-verify`. List the real names with `/mcp` in Claude Code (or a `tools/list` call) and update
  `capabilities.yaml`.
- The hosted server enforces the **same role-based access as the Exabeam UI**. Calls are attributed to the user
  (OAuth) or to the API key's application identity in the Exabeam Audit Log.
- Documented limits: up to **150,000 MCP calls per month** and **1,000 records** returned across applications
  per call. User-delegated sessions expire per tenant session settings (default **4 h**).
- Community servers: review the code, pin a commit, and run with least privilege. `hagoodarzi/Exabeam-MCP`
  states it *assumes* "Exabeam's REST API v2" endpoints; treat it as unverified against New-Scale. It is not
  mapped in `capabilities.yaml`.

## Regional endpoints (MCP and REST share the host)

| Region | MCP server URL | REST base |
|---|---|---|
| US West | `https://api.us-west.exabeam.cloud/mcp` | `https://api.us-west.exabeam.cloud` |
| US East | `https://api.us-east.exabeam.cloud/mcp` | `https://api.us-east.exabeam.cloud` |
| Canada | `https://api.ca.exabeam.cloud/mcp` | `https://api.ca.exabeam.cloud` |
| Europe | `https://api.eu.exabeam.cloud/mcp` | `https://api.eu.exabeam.cloud` |
| UK | `TODO-verify` (not in MCP doc) | `https://api.uk.exabeam.cloud` |
| Saudi Arabia | `https://api.sa.exabeam.cloud/mcp` | `https://api.sa.exabeam.cloud` |
| Singapore | `https://api.sg.exabeam.cloud/mcp` | `https://api.sg.exabeam.cloud` |
| Switzerland | `https://api.ch.exabeam.cloud/mcp` | `https://api.ch.exabeam.cloud` |
| Japan | `https://api.jp.exabeam.cloud/mcp` | `https://api.jp.exabeam.cloud` |
| Australia | `https://api.au.exabeam.cloud/mcp` | `https://api.au.exabeam.cloud` |

The docs publish the OAuth client ID for US West only (`a45c8b47-56b1-4b20-82d2-bb16fd548746`); other regions'
client IDs are `TODO-verify` (ask Exabeam or check the developer portal).

## Setup

### Claude (claude.ai / Desktop custom connector), as documented by Exabeam
Customize → Connectors → Add custom connector → name, Remote MCP Server URL for your region, OAuth Client ID,
leave OAuth Secret blank → Connect → enter your tenant domain (`yourcompany.exabeam.cloud`) → sign in.

### Claude Code
```bash
export EXABEAM_MCP_URL=https://api.us-west.exabeam.cloud/mcp
claude mcp add --transport http exabeam "$EXABEAM_MCP_URL"
# then in a session: /mcp -> exabeam -> Authenticate (browser login to your tenant)
```
Or copy `mcp.json` from this folder into your project's `.mcp.json`. If your Claude Code version needs a
pre-registered OAuth client ID for this server, pass it per the Claude Code docs (`TODO-verify`: Exabeam documents
the client ID only for the claude.ai connector flow).

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "exabeam": {
      "type": "remote",
      "url": "{env:EXABEAM_MCP_URL}",
      "enabled": true
    }
  }
}
```
Then run `opencode mcp auth exabeam` to complete the OAuth login.

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.exabeam]
url = "https://api.us-west.exabeam.cloud/mcp"
```
Then `codex mcp login exabeam` to complete the OAuth flow.

### REST script (no MCP)
```bash
export EXABEAM_BASE_URL=https://api.us-west.exabeam.cloud
export EXABEAM_CLIENT_ID=...       # API key (read-only role)
export EXABEAM_CLIENT_SECRET=...
python3 skills/vendors/exabeam/scripts/exabeam_api.py cases --since 24h --filter 'NOT stage:"CLOSED"'
```

## Least privilege

| Use | Credential | Permissions |
|---|---|---|
| Tier R (search, read cases/alerts, context tables, rules) | OAuth user with an analyst read-only role, or a dedicated API key | Search, Threat Center **view**, Context Management **view**, Threat Detection Management **view** (role names in the tenant's Access Control settings; exact names `TODO-verify`) |
| Tier R* (case notes, alert/case status) | Analyst user (OAuth) so changes are attributed to a person | Threat Center **manage** |
| Tier C (context-table writes used as block/watch lists, correlation rule changes) | Separate API key or engineer account, never the read key | Manage Context (needed for context-table writes per Exabeam docs), Threat Detection Management **manage** |

Exabeam allows up to 50 API keys per subscription: create one key for read and a separate one for any write
automation. Prefer **user-delegated OAuth** for interactive agents so actions are attributed to the analyst.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | MCP "run searches / get search results" (`TODO-verify`); API `POST /search/v2/events` | Exabeam search syntax, see skill |
| `siem.get_alert` | R | MCP "get case details", "get threat timeline" (`TODO-verify`); API `GET /threat-center/v1/alerts/{alertId}`, `GET /threat-center/v1/cases/{caseId}` | Case = analyst unit of work; alerts roll up into cases |
| `siem.update_alert` | R* | MCP "update cases", "update alerts", "create case notes" (`TODO-verify`); API `POST /threat-center/v1/cases/{caseId}`, `POST /threat-center/v1/alerts/{alertId}` | Notes endpoint `TODO-verify` |
| `siem.list_rules` | R | MCP "list correlation rules", "list analytics rules" (`TODO-verify`) | REST path `TODO-verify` |
| `siem.deploy_rule` | C | manual (Threat Detection Management UI) | Detection-engineering review first |
| `case.search` / `case.get` | R | Same as `siem.get_alert`; API `POST /threat-center/v1/search/cases` | |
| `case.create` / `case.update` / `case.comment` | R* | MCP "create cases", "update cases", "create case notes"; API `POST /threat-center/v1/cases`, `POST /threat-center/v1/cases/{caseId}` | |
| `asset.lookup` | R | MCP "search user and device entities", "entity details" (Attack Surface Insights); API context tables `GET /context-management/v1/tables`, `GET /context-management/v1/tables/{id}/records` | |
| `user.lookup`, `idp.get_user` | R | Context tables (HR / AD / Okta tables), MCP entity details | Context depends on onboarded tables |
| `idp.signin_logs` | R | `siem.search` with `activity_type:"authenticate"` | Depends on ingested IdP logs |
| `edr.search_telemetry`, `fw.traffic_logs`, `proxy.logs`, `dns.logs`, `cloud.audit_logs` | R | `siem.search` over the relevant `product`/`activity_type` | Exabeam is not the sensor; containment goes through the EDR/IdP/firewall packs |
| `ti.lookup` | E | manual / other packs | Exabeam threat-intel enrichment is applied at ingest; no confirmed TI lookup API |
| Containment (`edr.*`, `idp.*`, `fw.*` tier C) | C | Not in Exabeam MCP; use the product's own pack or SOAR | LogRhythm SmartResponse is console/AIE driven (`manual`) |
| LogRhythm `siem.get_alert` | R | API `lr-alarm-api/alarms/{alarmId}` (`TODO-verify` against your LogRhythm version) | See `references/api.md` |

## Tier C/D actions exposed by the hosted MCP server

Gate these with `preapproved_actions` (or deny them in the client's permission settings) once you know the
real tool names:
- **Create cases**, **update cases** (stage, assignee, priority, closure), **update alerts**, **create case
  notes**: tier R* per the contract (state on the alert/case only), but closing a case with a false-positive
  disposition hides real activity, so require approval for **closure**.
- No containment, rule deployment or context-table write functions are listed in the hosted MCP docs (2026-12).

## Gotchas
- **Region matters**: the MCP URL, OAuth endpoints and REST host must match the tenant's region.
- **Search body requires `fields` and both `startTime`/`endTime`** (ISO-8601); `limit` defaults to 3,000 rows and
  there is no documented cursor, so split long windows into smaller time slices.
- **Hosted MCP returns at most 1,000 records** per call and is capped at 150,000 calls/month per the docs.
- REST rate limits are not published in the pages checked (`TODO-verify`); the script backs off on HTTP 429.
- Exabeam announced deprecation of some older Threat Center APIs ("Deprecated Threat Center APIs Scheduled for
  Removal" notice on developers.exabeam.com): confirm the v1 paths before building long-lived automation.
- Context Management moved from `context-collectors/v1` (deprecated) to `context-management/v1`.
- Field names follow the **Exabeam Common Information Model (CIM)**; check the parsed fields in your tenant
  before trusting a query that returns nothing.
- LogRhythm SIEM is self-hosted: its REST API is reached through your LogRhythm API gateway with a bearer token
  issued in the Client Console (base URL and port depend on deployment, `TODO-verify`).

Sources (checked 2026-12): Exabeam MCP connect guide (link above); developers.exabeam.com reference pages
`search-2`, `threat-center-search-cases`, `threat-center-get-case-by-id`, `getcontext-managementv1tablesidrecords`;
docs.exabeam.com Threat Center APIs and Context Management APIs pages.
