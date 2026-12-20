# BeyondTrust integration pack (Password Safe / Privileged Remote Access / Identity Security Insights)

Status label: **`mcp-official`** (Pathfinder MCP gateway, read-only, tool names `TODO-verify`) + **`api`**
(session termination, request termination and credential rotation through the REST APIs)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to BeyondTrust privileged access
products. The operating skill is `skills/vendors/beyondtrust/SKILL.md`.

## Products covered

| Product | What the agent uses it for | API |
|---|---|---|
| Password Safe (BeyondInsight, on-prem or Cloud) | Managed (privileged) accounts, release requests, password/session checkouts, recorded sessions, BeyondInsight user audit, credential rotation, session/request termination | BeyondInsight & Password Safe API v3: `https://<host>/BeyondTrust/api/public/v3` |
| Privileged Remote Access (PRA, ex-Bomgar) | Access session listing and detail (who jumped where, commands, file transfers), Vault account activity and grants, session termination | Reporting API `/api/reporting` (XML), Configuration API `/api/config/v1`, Command API `/api/command/v2` |
| Identity Security Insights (ITDR / CIEM) | Identity detections and recommendations, identities, accounts and privileges across IdPs and cloud | Insights API `https://api.beyondtrust.io/sites/<site-id>/insights/v1/...` (detections parameters `TODO-verify`) |
| Remote Support, EPM, Entitle | Out of scope here (Pathfinder MCP exposes `rs___`, `epm-win-mac___`, `epml___`, `entitle___` namespaces) | — |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Pathfinder MCP gateway | official (BeyondTrust-hosted) | endpoint `https://mcp.beyondtrust.io/mcp`; docs https://docs.beyondtrust.com/bt-docs/docs/welcome-to-pathfinder-mcp-gateway and https://docs.beyondtrust.com/bt-docs/docs/configure-pathfinder-mcp | HTTP (JSON-RPC over HTTP POST) | Per-user MCP access token (`MCP_...`, 30/60/90 days or custom up to 1 year) sent as `Authorization: Bearer` | 2026-12 |
| Password Safe preview MCP server | official preview (BeyondTrust Beekeepers community post, Oct 2025, local Python, download gated behind login) | https://beekeepers.beyondtrust.com/technology-alliances-integrations-60/anthropic-claude-and-password-safe-preview-mcp-server-demo-video-7542 | stdio (`TODO-verify`) | `TODO-verify` | 2026-12 (superseded by Pathfinder; not recommended) |
| Community servers | none-known | GitHub search found none (Keyfactor `beyondtrust-beyondinsight-pam` is a PAM provider plugin, not MCP) | — | — | 2026-12 |

Pathfinder facts from the docs (checked 2026-12):
- One endpoint for all licensed products; tools are namespaced `password-safe___`, `pra___`, `insights___`,
  `rs___`, `epm-win-mac___`, `epml___`, `entitle___`, `platform___`. Tools appear only for products licensed and
  configured on the site.
- **The docs list no exact tool names**: discover them with `/mcp` in Claude Code or `tools/list`. Every mapping
  in `capabilities.yaml` therefore says `TODO-verify`.
- Operations are described as read-only (list, get, show, index). The site admin chooses **Read Only** or
  **Read and Write** under *Site AI Capability Settings → Platform AI Features*: choose **Read Only** for agents.
- Minimum versions: Password Safe 26.1 (enable the **MCP Server** group feature), PRA 26.1, Insights 26.04.1,
  Remote Support 26.1 (*Configuration → MCP Server*).
- Availability: one doc page and search snippets describe it as **Early Access, US region only**, while the welcome
  page lists several regions (`TODO-verify` for your site).
- The agent can only see what the token owner can see: create the token from a dedicated read-only user.

## Setup

1. Site admin enables MCP (*Site AI Capability Settings → Platform AI Features → Read Only*).
2. In Password Safe, enable the **MCP Server** group feature for the agent user's group.
3. Sign in as the dedicated read-only user → *Manage Profile → MCP Access Tokens* → generate a token (short expiry).
4. Store it in your secret manager and export it as `BT_MCP_TOKEN`.

### Claude Code
```bash
claude mcp add pathfinder "https://mcp.beyondtrust.io/mcp" --transport http --scope user \
  --header "Authorization: Bearer ${BT_MCP_TOKEN}"
```
The docs warn that Claude Code stores the header in plaintext in `~/.claude.json`. Prefer the project `.mcp.json`
from this folder, which keeps the `${BT_MCP_TOKEN}` placeholder and expands it from the environment.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "pathfinder": {
      "type": "remote",
      "url": "https://mcp.beyondtrust.io/mcp",
      "headers": { "Authorization": "Bearer {env:BT_MCP_TOKEN}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.pathfinder]
url = "https://mcp.beyondtrust.io/mcp"
bearer_token_env_var = "BT_MCP_TOKEN"
```
(Streamable HTTP support and the key name depend on your Codex version: `TODO-verify`.)

### API script (no MCP, or for response actions)
```bash
export BT_PS_URL=https://pws.example.com BT_PS_CLIENT_ID=... BT_PS_CLIENT_SECRET=...
python3 skills/vendors/beyondtrust/scripts/beyondtrust_api.py ps-user-audits --since 24h
```

## Least privilege

| Profile | Product | Grants |
|---|---|---|
| **Read (R/E)** | Password Safe | API registration (OAuth client credentials or API key with *runas* user and source-IP rules); user group with roles **Requestor** only if account listing is needed (no approve), **Session Auditor** / **Active Session Reviewer** (Read), feature permissions **User Audits (Read)**, **User Accounts Management (Read)**. Never *Password Safe Account Management (Full control)*. Do not let the agent retrieve credentials (`GET Credentials`) |
| | PRA | API account with **Reporting API** access (no recording download unless needed) and **Configuration API** read; no Command API |
| | Insights | PAT from a read-only Insights user (status changes are logged under the PAT owner) |
| | Pathfinder MCP | MCP token from the same read-only user; site MCP mode **Read Only** |
| **Response (C)** | Password Safe | Separate API registration and user: **Password Safe API Global Quarantine (Full control)** (terminate sessions/requests), **Password Safe Account Management (Full control)** (rotate), scoped by Smart Rule to in-scope accounts |
| | PRA | Separate API account with **Command API** permission |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.list_privileged` | R | Pathfinder `password-safe___*` / `pra___*` (`TODO-verify`) · API `GET ManagedAccounts`, PRA `GET /api/config/v1/vault/account/{id}/user` | Requestable accounts only show those the API user can request |
| `idp.get_user` | R | `TODO-verify` · API `GET Users?username=` | BeyondInsight user incl. `IsQuarantined`, `LastLoginDate` |
| `idp.audit_logs` | R | `TODO-verify` · API `GET UserAudits`, `GET Requests`, `GET Sessions`; PRA Reporting `AccessSessionListing`, `AccessSession`, `VaultAccountActivity` | Who checked out what, who jumped where |
| `idp.signin_logs` | R | manual / SIEM | BeyondInsight and PRA logons via syslog; `Users.LastLoginDate` only via API |
| `user.lookup` | R | API `GET Users` | Name, email, domain, quarantine flag |
| `cspm.findings` | R | Pathfinder `insights___*` (`TODO-verify`) · API Insights `/v1/detections`, `/v1/identities` | ITDR detections and CIEM recommendations |
| `idp.revoke_sessions` | C | API `POST Sessions/{id}/terminate`, `POST ManagedAccounts/{id}/Requests/terminate`; PRA `DELETE /api/command/v2/session/{lsid}` | Not in the read-only MCP gateway |
| `idp.reset_credentials` | C | API `POST ManagedAccounts/{id}/Credentials/change` | Random password when body omits `Password`; `UpdateSystem` default true |
| `idp.disable_user` / `idp.enable_user` | C | manual | BeyondInsight user quarantine/deactivate in console; REST endpoint `TODO-verify` |
| `idp.remove_role` | C | manual | Remove from Password Safe group / PRA group policy |
| `siem.search` | R | manual | BeyondInsight / PRA syslog in the SIEM, see queries.md |

## Tier C/D actions exposed by the MCP server (gate or deny)

The Pathfinder gateway is documented as read-only when the site is set to **Read Only**. If a site is set to
**Read and Write**, unknown write tools may appear: until the names are confirmed, put the whole server behind
`ask` and deny anything that looks like `*create*`, `*update*`, `*delete*`, `*rotate*`, `*checkout*`,
`*credential*`, `*terminate*`:
```json
{ "permissions": { "ask": ["mcp__pathfinder"],
                   "deny": ["mcp__pathfinder__*create*", "mcp__pathfinder__*update*", "mcp__pathfinder__*delete*",
                            "mcp__pathfinder__*rotate*", "mcp__pathfinder__*credential*", "mcp__pathfinder__*terminate*"] } }
```
(Wildcard support inside tool names depends on the client: `TODO-verify`; otherwise list exact names after `tools/list`.)
Any tool that **retrieves a password or secret** must be denied for agents (secret exposure).

## Gotchas
- **Password Safe sessions:** after OAuth (`POST Auth/connect/token`) or PS-Auth, call `POST Auth/SignAppin`; the
  session cookie must be sent on every call and expires after **20 minutes of inactivity**; `POST Auth/Signout` when done.
- **PS-Auth header format:** `Authorization: PS-Auth key=<key>; runas=<user>; pwd=[<password>];` (pwd only when the
  API registration requires it). API registrations restrict source IPs.
- Base path casing differs in docs (`/BeyondTrust/api/public/v3` vs `/beyondtrust/...`); the documented base is
  `/BeyondTrust/api/public/v3`.
- `GET ManagedAccounts` needs *Enable for API Access* on each account and returns only requestable accounts;
  `limit` default 1000, `offset` paging. `GET Sessions` caps results at 100,000.
- **Rate limits:** Password Safe not documented (`TODO-verify`). PRA Configuration API: 20 req/s and 15,000/h per API
  account (`X-RateLimit-*` headers). PRA OAuth tokens last 1 hour, max 30 valid tokens per API account.
- **PRA Reporting API returns XML** (the script converts to JSON); time parameters are UNIX epoch UTC with
  `duration` in seconds (`0` = until now).
- PRA `lsid` is 32 hex characters.
- Insights: base `https://api.beyondtrust.io/sites/<site-id>/insights`; only `/v1/identities` is shown with an example;
  `/v1/detections` exists in the reference but its parameters and pagination are `TODO-verify`.
- Credential rotation can break services and scheduled tasks that use the account: check dependencies first.

Sources (checked 2026-12): https://docs.beyondtrust.com/bt-docs/docs/welcome-to-pathfinder-mcp-gateway ,
https://docs.beyondtrust.com/bt-docs/docs/configure-pathfinder-mcp ,
https://docs.beyondtrust.com/bips/reference/beyondinsight-and-password-safe-api-usage ,
https://docs.beyondtrust.com/pra/v1/reference/reporting-api , https://docs.beyondtrust.com/pra/reference/apicommandv2sessionterminate ,
https://docs.beyondtrust.com/insights/docs/get-started-with-the-insights-api
