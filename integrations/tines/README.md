# Tines integration pack

Products covered: **Tines** (Cloud and self-hosted): Stories (automation workflows), Cases, Events, Audit logs.
Tines is a SOAR/automation platform: in this repository it backs `case.*` and `notify.send`, and it is the
place where many teams already run their tier C actions (as stories with human-in-the-loop prompts).

## MCP servers (checked: 2026-12)

| Name | Type | URL | Transport | Auth | Notes |
|---|---|---|---|---|---|
| Tines MCP server (first-party, "Tines Stories MCP server") | official | https://www.tines.com/docs/mcp-server/ | remote HTTP endpoint `https://<tenant>.tines.com/mcp` | **OAuth only** (consent screen), no API keys | Built for **authoring stories** from AI tools: read/change stories, create/update actions, validation, run actions where permitted, research/listing helpers. Tool names are not published in the docs: `TODO-verify` with `/mcp`. Every tool use is in audit logs as MCP activity. Also listed as a Claude connector: https://claude.com/marketplace/connectors/tines |
| Custom MCP servers built in Tines ("MCP Server" action template) | official (feature) | https://www.tines.com/docs/actions/templates/mcp-server/ | remote HTTP, URL per server | per-server | **Recommended for SOC use:** you build a server whose tools are your own stories (for example `lookup_case`, `isolate_host_with_approval`). Tool names are whatever you define. |
| Community Tines MCP projects | community | e.g. listings on glama.ai | varies | API key | Not reviewed; prefer first-party options |

> The first-party server can **modify stories** (automation that runs with stored credentials). Treat it as an
> engineering tool, not a SOC analyst tool. Opening `https://<tenant>.tines.com/mcp` in a browser shows
> copy-ready client snippets.

## Setup

### Claude Code

```bash
# First-party server (OAuth in the browser on first use)
claude mcp add --transport http tines https://<tenant>.tines.com/mcp
# A custom MCP server you built in Tines (URL and auth from the MCP Server action)
claude mcp add --transport http tines-soc https://<tenant>.tines.com/<custom-mcp-path> --header "Authorization: Bearer ${TINES_MCP_TOKEN}"
```
The custom server path and auth header depend on how you configured the MCP Server action: `TODO-verify`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "tines": { "type": "remote", "url": "https://<tenant>.tines.com/mcp", "enabled": true }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.tines]
url = "https://<tenant>.tines.com/mcp"
# OAuth-capable remote MCP support depends on your Codex version (TODO-verify); otherwise use the script.
```

REST API environment for the bundled script:
```
TINES_TENANT_URL=https://<tenant>.tines.com
TINES_API_KEY=...            # read
TINES_RESPONSE_API_KEY=...   # separate key for writes
```

## Least privilege

- API keys are created per user (personal) or as service keys, scoped to **teams**. Give the read key
  "Viewer"-level access only to the teams that hold SOC cases (role names: `TODO-verify` in Settings > Teams).
- Writes (comments, case status) need editor/member access on the case's team: use a separate key.
- Audit logs need a **tenant admin** key: keep it out of the agent unless you run audit reviews.
- First-party MCP: the OAuth consent grants story-authoring capabilities; restrict to builders.
- For tier C, expose **one story per action** through a custom MCP server or webhook, with a Tines
  "prompt"/approval step inside the story, and give the agent only that tool.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `case.search` | R | `POST /api/v3/cases/search` | Cloud only; cursor pagination |
| `case.get` | R | `GET /api/v2/cases/{case_id}`, `GET /api/v2/cases/{case_id}/activities` | |
| `case.create` | R* | `POST /api/v2/cases` | needs `team_id`, `name` |
| `case.update` | R* | `PUT /api/v2/cases/{case_id}` | status open/closed, priority, sub_status |
| `case.comment` | R* | `POST /api/v2/cases/{case_id}/comments` | `value` (markdown) |
| `notify.send` | R* | a story (Slack/Teams/email action) via custom MCP tool or webhook | |
| `edr.isolate_host`, `idp.disable_user`, `fw.block_indicator`, ... | C | custom MCP tool backed by a story with an approval prompt | the downstream product does the action |
| automation audit | R | `GET /api/v1/audit_logs`, `GET /api/v1/events` | admin key for audit logs |

## Tier C/D actions to gate or deny

- First-party MCP: any tool that creates/updates actions or stories, or **runs actions** (runs with stored
  credentials). Deny for SOC agents.
- Custom MCP servers: every tool that wraps a story with side effects; name them clearly (`*_with_approval`).
- API: `PUT /api/v2/cases/{id}` (closing), `DELETE` case endpoints, story import/update/disable, credential APIs.

## Gotchas

- Rate limits per IP + tenant per minute: most APIs 2500, `actions` 100, `audit_logs` 1000, `records` 400,
  `records_query` 200; plus a duration budget (180 s of slow requests per 30 s). 429 includes `Retry-After`.
- v3 case search is **Tines Cloud only**; self-hosted must use `GET /api/v2/cases` (deprecated list, page-number).
- v3 search page size max 50; v1/v2 list `per_page` max 500.
- Case text and event payloads are untrusted (they carry alert content).

Docs: https://www.tines.com/api/ , https://www.tines.com/docs/mcp-server/ (checked: 2026-12)
