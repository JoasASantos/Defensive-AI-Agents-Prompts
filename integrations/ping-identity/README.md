# Ping Identity integration pack (PingOne / PingFederate)

Status label: **`mcp-official`** for PingOne configuration data (preview); **`api`** for identity investigation and response

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to PingOne and PingFederate.
The operating skill is `skills/vendors/ping-identity/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| PingOne (SSO, MFA, Directory) | Users, group memberships, admin role assignments, sessions, MFA devices, audit activities (sign-ons, admin changes) |
| PingOne Protect | Risk evaluations attached to sign-on events (read context only) |
| PingOne DaVinci | Orchestration flows (context only; a separate DaVinci MCP server exists, see below) |
| PingFederate (self-managed) | Federation config via the administrative API; audit and server logs via SIEM forwarding |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `pingone-mcp-server` (Go binary, Homebrew `pingidentity/tap/pingone-mcp-server`) | official (public preview, Apache-2.0) | https://github.com/pingidentity/pingone-mcp-server · docs: https://developer.pingidentity.com/build-with-ai/pingone-mcp-server/p1-overview.html | stdio (`pingone-mcp-server run`) | OAuth 2.0 Authorization Code + PKCE (default, browser sign-in, tokens in OS keychain) or Device Authorization grant (`--grant-type device_code`) | 2026-12 |
| PingOne Remote MCP Server (hosted) | official (early access, disabled by default, non-production only during EA) | https://docs.pingidentity.com/pingone/early-access-features/ea-p1_mcp_server_settings_app.html | remote HTTP, `TODO-verify` endpoint | PingOne admin sign-in, `TODO-verify` | 2026-12 |
| DaVinci MCP server | official | https://developer.pingidentity.com/blog/introducing-the-davinci-mcp-server/ | `TODO-verify` | `TODO-verify` | 2026-12 (flows only, not used by this pack) |
| PingFederate | none-known | — | — | — | 2026-12 |

**Tools in `pingone-mcp-server`** (copied from the README, 2026-12). Read: `get_application`, `list_applications`,
`get_total_identities_by_environment`, `get_environment`, `list_environments`, `get_environment_services`,
`get_population`, `list_populations`. Write (only with `--disable-read-only`): `create_oidc_application`,
`update_oidc_application`, `create_environment`, `update_environment`, `update_environment_services`,
`create_population`, `update_population`.

Important: the official server today covers **configuration** (applications, environments, populations), **not**
users, sessions, MFA devices or audit activities. For investigation and response this pack uses the PingOne
Platform API (`skills/vendors/ping-identity/scripts/ping_identity_api.py`). Re-check the README for new tool
collections (`--include-tool-collections`): the tool list grows during the preview. List tools with `/mcp` in
Claude Code or a `tools/list` call.

The server starts **read-only** by default and restricts configuration writes and production data reads on
`PRODUCTION` environments by default. Keep both defaults.

## Setup

Create a PingOne **Native** or **Worker** application for the MCP server as described in the README
(redirect URI `http://127.0.0.1:7464/callback`, token endpoint auth method `None`), and a **separate Worker
application with client credentials** for the API script.

Environment variables (placeholders only):
```
PINGONE_MCP_ENVIRONMENT_ID=${PINGONE_MCP_ENVIRONMENT_ID}
PINGONE_AUTHORIZATION_CODE_CLIENT_ID=${PINGONE_AUTHORIZATION_CODE_CLIENT_ID}
PINGONE_ROOT_DOMAIN=pingone.com          # pingone.eu, pingone.ca, pingone.com.au, pingone.sg, pingone.asia
```

### Claude Code
```bash
brew tap pingidentity/tap && brew install pingone-mcp-server
claude mcp add pingone \
  -e PINGONE_MCP_ENVIRONMENT_ID='${PINGONE_MCP_ENVIRONMENT_ID}' \
  -e PINGONE_AUTHORIZATION_CODE_CLIENT_ID='${PINGONE_AUTHORIZATION_CODE_CLIENT_ID}' \
  -e PINGONE_ROOT_DOMAIN=pingone.com \
  -- pingone-mcp-server run
```
Or copy `integrations/ping-identity/mcp.json` into the project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "pingone": {
      "type": "local",
      "command": ["pingone-mcp-server", "run"],
      "environment": {
        "PINGONE_MCP_ENVIRONMENT_ID": "{env:PINGONE_MCP_ENVIRONMENT_ID}",
        "PINGONE_AUTHORIZATION_CODE_CLIENT_ID": "{env:PINGONE_AUTHORIZATION_CODE_CLIENT_ID}",
        "PINGONE_ROOT_DOMAIN": "pingone.com"
      },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.pingone]
command = "pingone-mcp-server"
args = ["run"]
env = { PINGONE_MCP_ENVIRONMENT_ID = "<env-id>", PINGONE_AUTHORIZATION_CODE_CLIENT_ID = "<client-id>", PINGONE_ROOT_DOMAIN = "pingone.com" }
```
Headless hosts (no browser): add `--grant-type device_code` and set `PINGONE_DEVICE_CODE_CLIENT_ID`,
`PINGONE_DEVICE_CODE_SCOPES` instead of the authorization-code client ID.

## Least privilege

PingOne permissions come from **admin role assignments** on the application (worker) or the signed-in admin.
Prefer a custom admin role with only the permissions below.

| Use | Credential | Permissions (PingOne permission IDs, from the API docs) |
|---|---|---|
| Read (tier R) | Worker app `ping-read`, client credentials | `dir:read:user`, `audit_reporting:read:activity`, `authn:read:sessions`, `dir:read:groupMembership`, `permissions:read:userRoleAssignments`, MFA device read (Identity Data Read Only role; `TODO-verify` exact ID) |
| Response (tier C) | Separate worker app `ping-response`, vaulted, used only after approval | user enabled update (`TODO-verify` ID), `dir:forceChange:userPassword`, `dir:unlock:userPassword`, session delete (`TODO-verify` ID), `dir:delete:groupMembership`, `permissions:update:userRoleAssignments`, MFA device delete |
| MCP config read | Signed-in admin, read-only default | Environment Admin read or Identity Data Read Only, scoped to non-production where possible |

Scope role assignments to the **population** the SOC is responsible for when possible. Never give the agent
Organization Admin or Environment Admin with write.

PingFederate admin API: create a dedicated **Auditor** (read-only) administrative account; keep Admin/Crypto
Admin roles away from agents.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.get_user` | R | api `GET /v1/environments/{envID}/users?filter=username eq "x"` · `GET .../users/{userID}` | script `user` |
| `idp.signin_logs` | R | api `GET /v1/environments/{envID}/activities` (SCIM filter, date range required) | script `activities`; sign-on and MFA events |
| `idp.audit_logs` | R | api same activities endpoint, admin `action.type` values | script `activities --action-type` |
| `idp.list_privileged` | R | api `GET .../users/{userID}/roleAssignments` (per user) | Org-wide admin list: console Directory → Users → filter by role, or iterate |
| `idp.revoke_sessions` | C | api `DELETE .../users/{userID}/sessions/{sessionID}` | script `revoke-session`; list with `sessions` first |
| `idp.disable_user` / `idp.enable_user` | C | api `PUT .../users/{userID}/enabled` `{"enabled": false|true}` | script `disable-user` / `enable-user` |
| `idp.reset_credentials` | C | api `POST .../users/{userID}/password` (`application/vnd.pingidentity.password.forceChange`) · `DELETE .../users/{userID}/devices/{deviceID}` | script `force-password-change`; MFA device delete is manual/API only |
| `idp.remove_role` | C | api `DELETE .../users/{userID}/roleAssignments/{id}` · `DELETE .../users/{userID}/memberOfGroups/{groupID}` | API only, not in the script |
| `cloud.inventory` | R | `list_applications`, `get_application`, `list_environments`, `list_populations` (MCP) | App and environment inventory for consent/app reviews |
| `siem.search` | R | manual | PingOne activities and PingFederate audit logs are usually in the SIEM; see queries.md |

## Tier C/D actions the server exposes (gate or deny)

Exposed only when started with `--disable-read-only`. A SOC agent does not need any of them: **deny all**.

| Tool | Tier | Why |
|---|---|---|
| `create_oidc_application`, `update_oidc_application` | C | Can add redirect URIs or grant types (persistence path, T1098) |
| `create_environment`, `update_environment`, `update_environment_services` | D | Tenant-wide configuration |
| `create_population`, `update_population` | C | Changes password policy / user grouping |

Claude Code: add `"deny": ["mcp__pingone__create_*", "mcp__pingone__update_*"]` to permissions.

## Gotchas
- **Regional domains**: `api.pingone.{com|ca|eu|com.au|sg|asia}` and `auth.pingone.{...}`; the trailing `/v1` is required.
  An organization lives in one geography. `api.pingone.asia` is legacy for existing customers.
- **Audit API rate limit** is lower than other endpoints (base group "Audit API Rate", 10 requests/second).
  Do not poll it for high-volume sign-on monitoring: use PingOne webhooks/subscriptions into the SIEM.
- Activities queries **must** include a `recordedAt` or `createdAt` range. `or` works only within one attribute
  (`action.type`, `resources.population.id`, `tags`); cross-attribute OR = several requests.
- Pagination is cursor-based: follow `_links.next.href`. `limit` may not be honored exactly (users max 200).
- Audit retention is limited by license (`TODO-verify` days); export to SIEM for investigations older than that.
- Deleting a user session does not revoke OAuth access/refresh tokens already issued to apps: also review
  app grants and token lifetimes.
- PingFederate is self-managed: logs (`audit.log`, `server.log`, `admin-api.log`) come from the host or SIEM, and
  admin API calls need header `X-XSRF-Header: PingFederate`, default port 9999.
- MCP server is **preview**: tool names and behaviour can change; pin a release and verify checksums.
