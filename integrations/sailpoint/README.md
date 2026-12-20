# SailPoint Identity Security Cloud integration pack

Status label: **`mcp-official`** (two hosted SailPoint MCP servers; narrow tool surface, so most
blue-team reads go through the REST API v3).

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to SailPoint Identity Security
Cloud (ISC, formerly IdentityNow). The operating skill is `skills/vendors/sailpoint/SKILL.md`.

SailPoint is an **identity governance** platform, not an authentication IdP. It answers "who has what access,
who granted it, when, and was it certified", which is exactly what N2/N3 needs after an identity compromise, for
privileged-access reviews, joiner/mover/leaver abuse and insider cases. Sign-in telemetry still comes from the
IdP (Okta, Entra ID, Ping, Duo).

## Products covered

| Product | What the agent uses it for |
|---|---|
| Identity Security Cloud: Search | `events`, `identities`, `accountactivities`, `entitlements`, `roles`, `accessprofiles` indices |
| ISC Accounts / Sources | Accounts per identity and per source; disable / enable / unlock (tier C) |
| ISC Access Requests | Who requested and approved access; revoke access (tier C) |
| ISC Certifications (campaigns) | Certification status and decisions for an identity or entitlement |
| ISC Identity Security Intelligence (MCP) | Per-identity profile, access, risk, access history and certifications (read-only) |
| SailPoint IdentityIQ (on-prem) | **Not covered** here (different API; SCIM). See gotchas. |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| SailPoint MCP Server: **Identity Intelligence** | official | https://developer.sailpoint.com/docs/extensibility/mcp-getting-started (endpoint `https://mcp.sailpoint.com/latest/intelligence/mcp`) | streamable HTTP (remote, hosted by SailPoint) | OAuth 2.1 + PKCE, pre-registered public client ID, scope `sp:identity-sec-intel:read` | 2026-12 |
| SailPoint MCP Server: **Access Requests** | official | same page (endpoint `https://mcp.sailpoint.com/latest/access-requests/mcp`) | streamable HTTP (remote) | OAuth 2.1 + PKCE, scope `idn:access-request:manage` | 2026-12 |
| `sailpoint-mcp` (schwarztim) | community | Listed at https://glama.ai/mcp/servers/schwarztim/sailpoint-mcp ; the GitHub repo `schwarztim/sailpoint-mcp` returned **404** on 2026-12 | stdio, `TODO-verify` | ISC Personal Access Token (client ID/secret) | 2026-12 (source not reachable: **do not use** until the source can be reviewed) |

Tool names (copied from https://developer.sailpoint.com/docs/extensibility/mcp-available-tools):

| Server | Tool | State change |
|---|---|---|
| Identity Intelligence | `get-identity-intelligence` (full intelligence package for one human identity) | no (read-only server) |
| Identity Intelligence | `get-identity-resource` (one paginated sub-resource for a human identity) | no |
| Access Requests | `list-requestable` | no |
| Access Requests | `list-request-identities` | no |
| Access Requests | `view-access-requests` | no |
| Access Requests | `submit-access-request` | **yes** (grants access after approval) |
| Access Requests | `cancel-access-request` | **yes** |

Notes:
- The global URL works for all tenants **except FedRAMP and data-sovereignty tenants**, which use
  `https://<tenant>.api.identitynow.com/latest/intelligence/mcp` (and `/latest/access-requests/mcp`) with a bearer token.
- The servers **do not support Dynamic Client Registration**, so `claude mcp add --transport http` cannot complete
  OAuth. SailPoint documents `mcp-remote` with a pre-registered client ID (below).
- Tools act with the permissions of the human who logs in (user-level OAuth, PKCE). Use an analyst account with
  read-only ISC user levels for the Intelligence server.
- The **Access Requests server is not a blue-team investigation tool**: it can only request/cancel access. Do not
  install it on SOC agents (there is nothing to read there that the API does not give, and `submit-access-request`
  is an access-granting action).

## Setup

1. In ISC: **Admin → Global → Security Settings → API Management**, create an OAuth client for the MCP server:
   public client (PKCE, no secret), grant type Authorization Code, redirect URL `http://localhost:13509/oauth/callback`,
   scope `sp:identity-sec-intel:read`. Copy the client ID into `SAILPOINT_MCP_CLIENT_ID`.
2. For direct API use (script), create a **separate** confidential API client (client credentials) or a Personal
   Access Token with only the read scopes listed under *Least privilege*.

```bash
export SAILPOINT_MCP_CLIENT_ID=...                                   # public PKCE client (MCP)
export SAIL_BASE_URL=https://<tenant>.api.identitynow.com            # API (script)
export SAIL_CLIENT_ID=...                                            # read client
export SAIL_CLIENT_SECRET=...
```

### Claude Code

Per SailPoint's Claude Code guide, add to `~/.claude.json` (user scope) or the project `.mcp.json`:

```json
{
  "mcpServers": {
    "sailpoint-intel": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.8.7", "https://mcp.sailpoint.com/latest/intelligence/mcp", "13509",
               "--static-oauth-client-info", "{\"client_id\": \"${SAILPOINT_MCP_CLIENT_ID}\"}",
               "--static-oauth-client-metadata", "{\"scope\": \"sp:identity-sec-intel:read\"}"]
    }
  }
}
```

Then run `claude`, `/mcp`, select `sailpoint-intel`, enter the tenant name and log in (SSO supported). Tools appear as
`mcp__sailpoint-intel__get-identity-intelligence` and `mcp__sailpoint-intel__get-identity-resource`.
(`mcp-remote` is a community bridge recommended by SailPoint; keep it pinned, as above.)

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "sailpoint-intel": {
      "type": "local",
      "command": ["npx", "-y", "mcp-remote@0.8.7", "https://mcp.sailpoint.com/latest/intelligence/mcp", "13509",
                  "--static-oauth-client-info", "{\"client_id\": \"{env:SAILPOINT_MCP_CLIENT_ID}\"}",
                  "--static-oauth-client-metadata", "{\"scope\": \"sp:identity-sec-intel:read\"}"]
    }
  }
}
```

(`TODO-verify` that your OpenCode version substitutes `{env:...}` inside `command` arrays; otherwise wrap the command
in a small launcher script that reads the variable.)

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.sailpoint-intel]
command = "npx"
args = ["-y", "mcp-remote@0.8.7", "https://mcp.sailpoint.com/latest/intelligence/mcp", "13509",
        "--static-oauth-client-info", "{\"client_id\": \"REPLACE_WITH_PUBLIC_CLIENT_ID\"}",
        "--static-oauth-client-metadata", "{\"scope\": \"sp:identity-sec-intel:read\"}"]
```

(The public PKCE client ID is not a secret, but keep it out of shared repos anyway.)

## Least privilege

**Read (tiers R/E)** — MCP: an analyst user with a read-oriented user level (for example a Helpdesk/Report admin role
your org uses for investigations) plus scope `sp:identity-sec-intel:read`. API client scopes:
`sp:search:read` (search over events, identities, account activities), `idn:accounts:read`,
`idn:campaign:read` (certifications, campaigns), `idn:access-request-status:read` (spec lists it as a user-auth scope;
use a user token or PAT for `/access-request-status`), `idn:sources:read`.

**Response (tiers C/D)** — separate API client, separate credentials, used only after approval:
`idn:accounts-state:manage` (disable / enable / unlock account), `idn:access-request:manage`
(REVOKE_ACCESS requests), `idn:identity-lifecycle-state:manage` (move an identity to an inactive lifecycle state,
ORG_ADMIN only). Never give the agent `ORG_ADMIN` on the read client.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.get_user` | R | `get-identity-intelligence`; API `POST /v3/search` (index `identities`) | Identity profile, manager, lifecycle state, attributes, access |
| `idp.audit_logs` | R | API `POST /v3/search` (index `events`); `GET /v3/account-activities` | Access granted/revoked, source changes, admin actions, provisioning |
| `idp.list_privileged` | R | API `POST /v3/search` (index `identities`, filter on privileged entitlements/roles) | Mark which entitlements are privileged in your tenant |
| `idp.signin_logs` | R | API `POST /v3/search` (index `events`, ISC console sign-ins only) | **Not** a workforce sign-in source; use the IdP |
| `user.lookup` | R | `get-identity-intelligence`; `identities` index | HR-sourced attributes (department, manager, employment status) |
| `case.get` (access review context) | R | API `GET /v3/certifications`, `GET /v3/campaigns` | Certification decisions as evidence |
| `idp.disable_user` / `idp.enable_user` | C | API `POST /v3/accounts/{id}/disable` / `/enable` | Per **account** on a source; disables the identity's accounts one by one |
| `idp.remove_role` | C | API `POST /v3/access-requests` with `requestType: REVOKE_ACCESS` | Revoke a role, access profile or entitlement |
| `idp.reset_credentials` | C | manual | Done in the IdP / target source, not ISC |
| `idp.revoke_sessions` | C | manual | Done in the IdP (Okta, Entra ID) |

## Tier C/D actions exposed by MCP servers (gate or deny)

- Access Requests server: `submit-access-request`, `cancel-access-request`. **Deny** both on SOC agents
  (do not install that server; or block `mcp__sailpoint-access__*` in client permissions).
- The Identity Intelligence server is read-only per SailPoint docs.

## Gotchas

- **Search pagination:** `limit` up to 10,000 on `/v3/search`; page beyond 10,000 with `searchAfter` and a stable
  `sort` (include `id`). Large `terms` filters are limited to ~800 values.
- **List endpoints** (`/v3/accounts`, `/v3/certifications`, ...) cap `limit` at 250; use `offset` and
  `count=true` (returns `X-Total-Count`).
- **Rate limits:** some endpoints document 1000 requests / 10 s per client ID (certifications, campaigns);
  generic tenant limits `TODO-verify`. HTTP 429 returns `Retry-After`.
- **Account vs identity:** disabling an *account* on one source leaves the identity's other accounts active; for a
  leaver-style lockout use the identity's lifecycle state (ORG_ADMIN, tier C) or disable each account.
- Disable/enable are **asynchronous** (return a task ID); verify with `GET /v3/accounts/{id}` afterwards.
- `events` index retention and exact event `type`/`technicalName` values vary per tenant: `TODO-verify` with a
  `/v3/search/aggregate` on `type` before relying on a hunt query.
- API versions: v3 is GA; newer endpoints live under `/v2024`, `/v2025` and `/beta` with `X-SailPoint-Experimental`
  headers. The script uses v3 only.
- IdentityIQ (on-prem) is a different product; the community `sailpoint-iiq-mcp-server` (SCIM) is not covered.
