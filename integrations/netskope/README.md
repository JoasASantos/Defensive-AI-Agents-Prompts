# Netskope One SSE (CASB, SWG, DLP, NPA): integration pack

Status: `mcp-official` (hosted **technology preview**, access by request) + `mcp-community` (NPA only) + `api`. Checked: 2026-12.

## Products covered
- **Netskope One SWG / CASB (inline + API):** page, application, network events; alerts (DLP, malware,
  malsite, compromised credential, UBA, policy, quarantine, watchlist...).
- **Netskope DLP:** DLP incidents and forensics.
- **NPA** (Netskope Private Access): publishers, private apps, policies (community MCP server).
- REST API v2 (`https://<tenant>.goskope.com/api/v2/...`).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Netskope MCP Server (hosted technology preview) | official (preview, sign-up required) | Announcement: https://community.netskope.com/blogs-21/introducing-the-netskope-mcp-server-netskope-hosted-technology-preview-the-evolution-of-context-aware-security-8328 · Docs: https://docs.netskope.com/en/netskope-copilot-for-mcp-server · Endpoint pattern `https://mcp-preview.goskope.com/{tenant_name}/{access_code}/mcp` | remote HTTP (`mcp-remote` bridge in the vendor example) | REST API v2 token as `Authorization: Bearer`, plus a 6-character access code in the URL | 2026-12 |
| netskope-mcp / `@johnneerdael/ns-private-access-mcp` | community (maintainer: John Neerdael; low star count) | https://github.com/johnneerdael/netskope-mcp | Streamable HTTP at `/mcp` (also stdio via `node build/index.js`) | `NETSKOPE_BASE_URL` + `NETSKOPE_TOKEN` (README also mentions `NETSKOPE_API_TOKEN`) | 2026-12 |

**Tool names:** neither server publishes a tool list we could confirm. The official preview groups "over 60
tools" by API (Events, Incidents, Services & Policy, Users/SCIM, Documentation Search) and points to the user
guide at `mcp-preview.goskope.com`. The community server covers NPA (publishers, private apps, local brokers,
policy, SCIM, steering, alerts). All MCP mappings in `capabilities.yaml` are `TODO-verify`: after connecting,
list tools with `/mcp` (Claude Code) or `tools/list`, then fill them in.

**Community server warning:** review the code, pin a version or commit, run with a read-only token, and do not
expose its HTTP port outside localhost.

## Setup

**Claude Code** (official hosted preview, via `mcp-remote`)
```bash
claude mcp add netskope -- npx -y mcp-remote \
  "https://mcp-preview.goskope.com/${NETSKOPE_TENANT}/${NETSKOPE_MCP_ACCESS_CODE}/mcp" \
  --header "Authorization: Bearer ${NETSKOPE_API_TOKEN}"
```
Or copy `mcp.json` from this folder into `.mcp.json`.

**OpenCode** (`opencode.json`)
```json
{
  "mcp": {
    "netskope": {
      "type": "local",
      "command": ["npx", "-y", "mcp-remote",
        "https://mcp-preview.goskope.com/{env:NETSKOPE_TENANT}/{env:NETSKOPE_MCP_ACCESS_CODE}/mcp",
        "--header", "Authorization: Bearer {env:NETSKOPE_API_TOKEN}"],
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)
```toml
[mcp_servers.netskope]
command = "npx"
args = ["-y", "mcp-remote", "https://mcp-preview.goskope.com/<tenant>/<access_code>/mcp",
        "--header", "Authorization: Bearer ${NETSKOPE_API_TOKEN}"]
env = { NETSKOPE_API_TOKEN = "${NETSKOPE_API_TOKEN}" }
```

## Least privilege (REST API v2 tokens)
Create tokens in **Settings → Tools → REST API v2** and add only the endpoints needed, each with Read or
Read+Write:
- **Read token** (tiers R/E): `/api/v2/events/datasearch/*` (Read), `/api/v2/events/dataexport/events/*` and
  `/api/v2/events/dataexport/alerts/*` (Read), `/api/v2/incidents/dlpincidents` (Read, forensics), `/api/v2/policy/urllist` (Read), `/api/v2/scim/Users` (Read).
  Use it for the MCP server and `netskope_api.py`.
- **Response token** (tier C): `/api/v2/policy/urllist` (Read+Write), `/api/v2/policy/urllist/deploy`
  (Read+Write), `/api/v2/incidents/update` (Read+Write) for status changes (R*). Export as `NETSKOPE_RESPONSE_API_TOKEN`.
- DLP forensics returns matched content: restrict to analysts with need-to-know.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `proxy.logs` | R | API `GET /api/v2/events/datasearch/page` · MCP `TODO-verify` | Page events (SWG web transactions) |
| `siem.search` (CASB app events) | R | API `GET /api/v2/events/datasearch/application` | App activity: upload, share, login |
| `fw.traffic_logs` / `ndr.flows` | R | API `GET /api/v2/events/datasearch/network` | Cloud Firewall / NPA network events |
| `siem.get_alert` | R | API `GET /api/v2/events/datasearch/alert` (`query=alert_type eq '...'`) | All alert types |
| `dlp.incidents` | R | API `GET /api/v2/events/datasearch/incident` / dataexport `events/incident`; forensics `GET /api/v2/incidents/dlpincidents/{id}/forensics` | Forensics = sensitive content |
| `dlp.update_incident` | R* | API `/api/v2/incidents/update` | Method and body: `TODO-verify` |
| `cloud.audit_logs` | R | API `GET /api/v2/events/datasearch/audit` (`TODO-verify` type) or dataexport `events/audit` | Admin audit |
| `idp.get_user` / `user.lookup` | R | API `GET /api/v2/scim/Users` | SCIM-provisioned users |
| `fw.block_indicator` | C | API urllist append + `POST /api/v2/policy/urllist/deploy` | URL list must be bound to a block policy |
| `dlp.policies` / `fw.get_rules` | R | manual (console) · MCP `TODO-verify` | No confirmed public policy read endpoint |
| `asset.lookup` | R | API dataexport `clientstatus` iterator (`TODO-verify`) · console Devices | |

## Tier C/D actions exposed by MCP servers (gate or deny)
- Official preview: policy updates, URL list deployment, app tagging, SCIM provisioning (per the
  announcement). Exact tool names `TODO-verify`; deny any tool containing `update`, `deploy`, `create`,
  `delete`, `scim` until reviewed.
- Community NPA server: publisher/app/policy create, update and delete tools (tier C; delete = tier D).
- Token permissions are the real guardrail: give the MCP server a Read-only token.

## Gotchas
- **Rate limit:** 4 requests/second per endpoint per tenant; 429 body `"API rate limit exceeded"`; honour
  `ratelimit-reset` / `wait_time`.
- **Dataexport iterators** (`index` + `operation=next|head|tail|resend|<epoch>`) are stateful per index and
  must be single-threaded: never reuse the SIEM connector's index name. Use `datasearch` for ad hoc queries.
- `datasearch` times are Unix seconds (`starttime`, `endtime`); default query timeout 180 s.
- Regional/GovCloud tenants have different hostnames (`<tenant>.eu.goskope.com`, `TODO-verify` for yours).
- Event retention in the tenant depends on licence (commonly 90 days for events, `TODO-verify`); older data
  is in the SIEM via Log Streaming / Cloud Exchange.
- Preview MCP: features and tool names will change; pin `mcp-remote` version.
