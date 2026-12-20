# Cloudflare: integration pack

Status: `mcp-official` (Cloudflare API MCP server, code mode) + `api` (REST v4 and GraphQL Analytics)

## Products covered
- Application security: WAF (managed rules, custom rules, rate limiting), IP Access rules, account-level Lists, Security Events.
- Cloudflare One / Zero Trust: Gateway (DNS, HTTP, network policies), Access (login logs, session revocation), CASB, DEX.
- DNS (zones, records), account audit logs, GraphQL Analytics, Radar (internet-level context).

## MCP servers

All servers below are **official** (repository `cloudflare/mcp-server-cloudflare`, and `cloudflare/mcp` for the API server).
Every server speaks **Streamable HTTP at `/mcp`**; the old `/sse` URLs now return `410 Gone`.

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Cloudflare API MCP Server (`cloudflare-api`) | official | https://mcp.cloudflare.com/mcp (source https://github.com/cloudflare/mcp) | http | OAuth (choose permissions at consent) or Cloudflare API token as bearer | 2026-12 |
| Cloudflare One CASB server | official | https://casb.mcp.cloudflare.com/mcp | http | OAuth | 2026-12 |
| Digital Experience Monitoring (DEX) server | official | https://dex.mcp.cloudflare.com/mcp | http | OAuth | 2026-12 |
| Documentation server | official | https://docs.mcp.cloudflare.com/mcp | http | none / OAuth | 2026-12 |
| Audit Logs, DNS Analytics, GraphQL, Logpush, Radar servers | official, **deprecated** (migrate to the API server) | `https://auditlogs.mcp.cloudflare.com/mcp`, `dns-analytics.`, `graphql.`, `logs.`, `radar.` | http | OAuth | 2026-12 |

Index: https://github.com/cloudflare/mcp-server-cloudflare (checked 2026-12).

**Tools of the API server** (copied from the `cloudflare/mcp` README): `search` (runs JavaScript against the
Cloudflare OpenAPI spec to find endpoints), `execute` (runs JavaScript that calls `cloudflare.request()`),
`docs` (searches developer docs), `whoami` (authenticated user/account). Code mode can be turned off with
`https://mcp.cloudflare.com/mcp?codemode=false`, in which case the tool list changes: `TODO-verify` with `/mcp`.
Tools of the CASB and DEX servers: `TODO-verify` (list them with `/mcp` in Claude Code or a `tools/list` call).

> **Important:** `execute` can call **any** endpoint the token or OAuth grant allows, including writes and
> deletes. The server has no read-only mode. Gating therefore relies on (1) a read-only token for the MCP
> connection and (2) client-side approval for `execute`.

## Setup

### Claude Code
```bash
# OAuth (browser consent, pick read-only permissions)
claude mcp add --transport http cloudflare-api https://mcp.cloudflare.com/mcp
# Token mode for headless use (read-only token!)
claude mcp add --transport http cloudflare-api https://mcp.cloudflare.com/mcp \
  --header "Authorization: Bearer ${CLOUDFLARE_API_TOKEN_READ}"
claude mcp add --transport http cloudflare-casb https://casb.mcp.cloudflare.com/mcp
```
or copy `mcp.json` into your project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "cloudflare-api": {
      "type": "remote",
      "url": "https://mcp.cloudflare.com/mcp",
      "headers": { "Authorization": "Bearer {env:CLOUDFLARE_API_TOKEN_READ}" }
    },
    "cloudflare-casb": { "type": "remote", "url": "https://casb.mcp.cloudflare.com/mcp" }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.cloudflare-api]
url = "https://mcp.cloudflare.com/mcp"
bearer_token_env_var = "CLOUDFLARE_API_TOKEN_READ"
```
(Codex remote-server keys depend on the Codex version; older versions need a stdio bridge such as
`npx mcp-remote https://mcp.cloudflare.com/mcp`. `TODO-verify` against your Codex release.)

## Least privilege

API tokens with **Client IP Address Filtering** are not supported by the MCP server. Account tokens need
`Account Resources : Read` so the server can discover the account ID.

| Profile | Token permissions | Used for |
|---|---|---|
| **Read (tiers R/E)** | Zone: `Zone Read`, `DNS Read`, `Firewall Services Read`, `Analytics Read`, `Logs Read`; Account: `Account Settings Read`, `Account Filter Lists Read`, `Account Firewall Access Rules Read`, `Access: Audit Logs Read` or `Zero Trust Read`, `Account Analytics Read` | MCP connection, `cloudflare_api.py`, dashboards, hunting |
| **Response (tier C)** | `Account Filter Lists Edit` (add IPs to a block list), `Account Firewall Access Rules Write` / zone `Firewall Services Write` (IP Access rules, custom rules), `Access: Organizations, Identity Providers, and Groups Write` (revoke a user's Access sessions), `Zero Trust Write` (Gateway policy) | Only through `cloudflare_api.py ... --execute --confirm` after approval |

Use **two tokens**: `CLOUDFLARE_API_TOKEN_READ` for MCP and reads, `CLOUDFLARE_API_TOKEN_RESPONSE` for
containment, held by the approver or a SOAR, never in the MCP config. Permission names follow the API docs;
`TODO-verify` exact labels in the dashboard token builder.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `waf.events` | R | `execute` → GraphQL `firewallEventsAdaptive` / `cloudflare_api.py waf-events` | Security Events dataset; ~31-day retention limit on GraphQL (`notOlderThan` per plan) |
| `waf.rules` | R | `execute` → `GET /zones/{zone_id}/rulesets` / `cloudflare_api.py rulesets` | Managed + custom rulesets, rate limiting rules |
| `waf.block` | C | API `POST /accounts/{account_id}/rules/lists/{list_id}/items` (list referenced by a block rule) or `POST /{accounts|zones}/{id}/firewall/access_rules/rules` mode `block` | `cloudflare_api.py block-ip --execute --confirm <ip>` |
| `waf.change_rule` | C | API rulesets update (`TODO-verify` endpoint per phase) / dashboard | Prefer `managed_challenge` or `log` before `block` |
| `fw.block_indicator` | C | Same as `waf.block` (Lists) or Gateway list + rule (`TODO-verify`) | For egress (Gateway) block, use a Gateway DNS/HTTP policy |
| `fw.get_rules` | R | `GET /accounts/{account_id}/gateway/rules` / `cloudflare_api.py gateway-rules` | Zero Trust Gateway policies |
| `dns.logs` | R | Gateway DNS logs via Logpush to SIEM / GraphQL dataset `TODO-verify` | API pull of raw Gateway logs is not offered; Logpush is the system of record |
| `proxy.logs` | R | Gateway HTTP logs via Logpush / SIEM | manual / SIEM |
| `idp.signin_logs` | R | `GET /accounts/{account_id}/access/logs/access_requests` / `cloudflare_api.py access-logs` | Access login events (not IdP primary auth) |
| `idp.revoke_sessions` | C | `POST /accounts/{account_id}/access/organizations/revoke_user` / `cloudflare_api.py revoke-access-user --execute` | Revokes the user's Access tokens across apps |
| `cloud.audit_logs` | R | `GET /accounts/{account_id}/audit_logs` / `cloudflare_api.py audit-logs` | Who changed WAF, DNS, Access, tokens |
| `cloud.inventory` | R | `GET /zones`, `GET /zones/{zone_id}/dns_records` / `cloudflare_api.py zones`, `dns-records` | Exposure, dangling records |
| `cspm.findings` | R | CASB MCP server (tools `TODO-verify`) / Security Center (dashboard) | SaaS misconfigurations |
| `ti.lookup` | E | Radar (deprecated Radar MCP; API server `execute` → Radar endpoints, `TODO-verify`) | Public context only; never send internal names |
| `siem.search` | R | manual | Cloudflare is not a SIEM: query Logpush data in your SIEM (`references/queries.md`) |

## Tier C/D actions reachable through MCP

The `cloudflare-api` server exposes **one generic tool, `execute`**, which can perform any write the
credential allows, for example: create/modify/delete WAF custom rules and rulesets, add/remove IP Access
rules and List items, change DNS records (D if deleting), revoke Access users, change Gateway policies,
purge cache, delete Workers. Recommended controls:
- Connect MCP with the **read token only** (OAuth: grant only Read permissions at consent).
- In Claude Code, keep `mcp__cloudflare-api__execute` on **ask** (do not add it to `permissions.allow`);
  `search`, `docs`, `whoami` can be allowed.
- Run containment with `cloudflare_api.py` and the response token after approval.

## Gotchas
- Global API rate limit: **1,200 requests per 5 minutes per user** (dashboard + keys + tokens combined);
  exceeding it blocks calls for 5 minutes with HTTP 429 and `retry-after`. GraphQL is cost-based (max 320 per 5 min).
- GraphQL `firewallEventsAdaptive`: query windows are limited by `maxDuration`, `maxPageSize`, `notOlderThan`
  (query `settings` to read your zone's limits). Older data → Logpush/SIEM.
- Some endpoints (e.g. `GET /zones`) return an **empty list instead of 403** when a scope is missing: an empty
  answer is not proof of absence.
- Adding List items is **asynchronous** (`operation_id`) and only one bulk operation can be pending per account.
- Legacy Global API Key (`X-Auth-Email` + `X-Auth-Key`) works but is all-powerful; do not use it for agents.
- Zone ID vs account ID: most WAF reads are per zone; Lists, Access, Gateway, audit logs are per account.
