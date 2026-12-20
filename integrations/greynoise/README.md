# GreyNoise integration pack

Status: `mcp-official`

## Products covered
- **GreyNoise Intelligence platform / API v3**: IP context (internet scanner "noise" and business-service /
  RIOT classification), GNQL search and stats, tags, CVE exploitation activity, IP timeline.
- **Community API** (free, limited fields and weekly quota) is supported by the script as a fallback.
- Out of scope: GreyNoise sensors / session PCAP management (the MCP server exposes them; see "write tools").

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| GreyNoise MCP Server (`@greynoise/greynoise-mcp-server`) | official | https://github.com/GreyNoise-Intelligence/greynoise-mcp-server, docs https://docs.greynoise.io/docs/mcp-server, security notes https://docs.greynoise.io/docs/mcp-server-security | stdio (default); streamable HTTP with `--transport http` (Bearer token per request, port `$PORT`, default 9191) | `GREYNOISE_API_KEY` (**Enterprise** API key) | 2026-12 |
| `mcp-greynoise` (npm) | community (personal account `nickjlucker`, low activity) | https://socket.dev/npm/package/mcp-greynoise | stdio | API key | 2026-12 |

> GreyNoise docs reference the repo under both `GreyNoise-Intelligence` and `greynoise-labs` GitHub orgs and the
> security page mentions a package name `@greynoise/mcp-server`. The install docs use `@greynoise/greynoise-mcp-server`.
> Confirm the package name on npm and **pin a version** before production use.

Community server warning: review the code, pin a commit or version, and run it with a least-privilege key.

### Tools (copied from the official README / docs, 2026-12)
- IP: `lookup-ip-context`, `quick-check-ip`, `multi-ip-check`, `riot-lookup`
- GNQL: `gnql-query`, `gnql-metadata-query`, `gnql-stats`, Recall `gnql-timeseries`, `gnql-timeseries-stats`
- Tags: `get-tag-list`, `search-tags`, `get-tag-details`, `get-tag-activity`, `analyze-tags-activity`
- CVE: `get-cve-details`, `get-trending-vulnerabilities`
- Sessions (entitlement): `search-sessions`, `session-fields`, `session-counts`, `session-connections`,
  `session-timeseries`, `session-unique-values`, `get-session`, `get-session-pcap`, `export-sessions-pcap`, `export-session-data`
- BSI (license): `bsi-lookup`, `bsi-bulk-lookup`, `bsi-trust-stats`, `bsi-company-stats`, `bsi-category-stats`
- Callback / C2 (entitlement): `callback-ip-lookup`, `list-callback-ips`, `export-callback-ips`, `callback-overview`
- Blocklists and alerts (**write**, entitlement): see below.

The docs page lists 12 tools and the repo README about 48; the set you get depends on version and entitlements.
Run `/mcp` (Claude Code) or `tools/list` to see what your build exposes.

## Setup

### Claude Code
```bash
claude mcp add greynoise --env GREYNOISE_API_KEY=${GREYNOISE_API_KEY} -- npx -y @greynoise/greynoise-mcp-server --transport stdio
```
Or merge `mcp.json` from this folder into the project `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "greynoise": {
      "type": "local",
      "command": ["npx", "-y", "@greynoise/greynoise-mcp-server", "--transport", "stdio"],
      "environment": { "GREYNOISE_API_KEY": "{env:GREYNOISE_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.greynoise]
command = "npx"
args = ["-y", "@greynoise/greynoise-mcp-server", "--transport", "stdio"]
env_vars = ["GREYNOISE_API_KEY"]   # forwards the variable from your shell
```
(`env_vars` forwards variables from the shell; if your Codex version lacks it, use an `env = { ... }` table filled
by a wrapper script, never a committed literal key.)

## Least privilege
- GreyNoise API keys are **per user** and not scoped by permission. Use a dedicated service user for the agent,
  not an analyst's personal key, so usage can be tracked and the key rotated.
- **Read/enrich (R/E):** the agent key only needs IP lookup, GNQL, tags and CVE entitlements.
- **Write (blocklists, alerts):** keep them out of the agent. Deny the write tools in the client (below). If a
  team manages GreyNoise blocklists that feed firewalls, use a separate user and key that is not in the agent's environment.
- HTTP transport: set `MCP_ALLOWED_HOSTS`, put it behind TLS, and do not expose it beyond localhost without auth.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` (IP) | E | `quick-check-ip`, `lookup-ip-context`, `multi-ip-check`, `riot-lookup`; API `GET /v3/ip/{ip}`, `POST /v3/ip` | Public IPs only. Never send RFC1918 or customer-owned addresses (pointless and a leak) |
| `vuln.intel` | E | `get-cve-details`, `get-trending-vulnerabilities`; API `/v3/cves` (TODO-verify method) | "Is this CVE being mass-exploited right now" |
| `ti.reports` | R | `gnql-stats`, `get-tag-details`, `get-tag-activity`, `analyze-tags-activity`; API `GET /v3/gnql/stats`, `/v3/tags` | Campaign sizing, tag (exploit/scanner) context |
| `fw.block_indicator` | C | manual (GreyNoise blocklist UI or the firewall pack) | Server write tools exist but are not mapped |

Not provided: SIEM, EDR, identity, case management. GreyNoise is an enrichment source; combine it with those packs.

## Tier C/D actions exposed by the MCP server (gate or deny)
| Tool | Effect | Suggested policy |
|---|---|---|
| `create-blocklist`, `update-blocklist` | Changes a dynamic blocklist that firewalls may pull | **deny** for the agent; tier C if allowed |
| `delete-blocklist` | Removes a blocklist (breaks downstream feeds) | **deny** (tier D) |
| `create-alert`, `update-alert`, `enable-alert`, `disable-alert`, `delete-alert`, `test-alert-webhook` | Changes GreyNoise alerting | deny, or ask every time |
| `get-session-pcap`, `export-sessions-pcap`, `export-session-data` | Bulk export | ask (data volume) |

Claude Code example (`.claude/settings.json`):
```json
{ "permissions": { "deny": [
  "mcp__greynoise__create-blocklist", "mcp__greynoise__update-blocklist", "mcp__greynoise__delete-blocklist",
  "mcp__greynoise__create-alert", "mcp__greynoise__update-alert", "mcp__greynoise__delete-alert",
  "mcp__greynoise__enable-alert", "mcp__greynoise__disable-alert", "mcp__greynoise__test-alert-webhook"
] } }
```

## Gotchas
- **API v3 only.** v2 endpoints were deprecated on 2025-07-28 and decommissioned (migration matrix:
  https://docs.greynoise.io/docs/v2-v3-api-migration-matrix). Old scripts that call `/v2/noise/context` fail.
- `GET /v3/ip/{ip}` merges Internet Scanner and Business Service (RIOT) data. `?quick=true` returns only classification.
- Multi lookup: `POST /v3/ip` with up to 10,000 IPs. Use it for bulk, not a loop of single calls.
- GNQL pagination uses `scroll` + `size` (max 10,000); keep paging while `request_metadata.complete` is false.
  A **206** response means results were truncated by plan limits.
- Community API (`/v3/community/{ip}`) has weekly quotas and a reduced field set; it is listed as replaced by `/v3/ip/{ip}`.
- "Not seen by GreyNoise" means **not mass-scanning the internet**; it does not mean benign. Targeted attackers are
  usually not in GreyNoise. "benign" / RIOT means a known business service, which can still be abused (cloud hosting).
- Rate limits are plan-specific and not published; the script backs off on HTTP 429.
