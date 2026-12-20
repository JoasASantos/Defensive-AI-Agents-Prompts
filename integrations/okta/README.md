# Okta Workforce Identity: integration pack

Status: `mcp-official` (read tools) + `api` (session revocation, suspend, factor reset)

## Products covered
- Okta Workforce Identity Cloud: System Log, Users, Groups, Applications, Policies, Factors, Admin roles.
- Identity Threat Protection (ITDR, user risk): API only (`/api/v1/users/{userId}/risk`), `TODO-verify` licensing per tenant.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `okta-mcp-server` | official (Okta GitHub org) | https://github.com/okta/okta-mcp-server | stdio (launched as a command; `docker run -i`) | OAuth 2.0 Device Authorization Grant (interactive) or Private Key JWT (service app) | 2026-12 |

Install options from the README: `uvx okta-mcp-server`, `pipx install okta-mcp-server`, Docker, or `uv sync` from a clone.
Environment variables: `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, `OKTA_SCOPES`, plus `OKTA_PRIVATE_KEY` and `OKTA_KEY_ID`
for Private Key JWT. Optional: `OKTA_LOG_LEVEL`, `OKTA_LOG_FILE`, `OKTA_MCP_INCLUDE_RAW`.

Tool names below are copied from the server README (checked 2026-12). The README marks read tools with
`readOnlyHint: true` and write tools that delete, deactivate, remove, replace or update as destructive, but
**annotations are hints, not enforcement**. List the tools your version exposes with `/mcp` in Claude Code or `tools/list`.

## Setup

Create an **API Services** app (or Native app for device grant) in Okta Admin Console, grant only the scopes
below, and assign it an admin role that matches (Read-only Administrator for the read profile).

### Claude Code
```bash
claude mcp add okta --env OKTA_ORG_URL=${OKTA_ORG_URL} --env OKTA_CLIENT_ID=${OKTA_CLIENT_ID} \
  --env OKTA_SCOPES="okta.users.read okta.groups.read okta.apps.read okta.logs.read okta.policies.read" \
  -- uvx okta-mcp-server
```
or copy `mcp.json` into your project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "okta": {
      "type": "local",
      "command": ["uvx", "okta-mcp-server"],
      "environment": {
        "OKTA_ORG_URL": "{env:OKTA_ORG_URL}",
        "OKTA_CLIENT_ID": "{env:OKTA_CLIENT_ID}",
        "OKTA_SCOPES": "okta.users.read okta.groups.read okta.apps.read okta.logs.read okta.policies.read"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.okta]
command = "uvx"
args = ["okta-mcp-server"]
env = { OKTA_ORG_URL = "https://your-org.okta.com", OKTA_CLIENT_ID = "0oa...", OKTA_SCOPES = "okta.users.read okta.groups.read okta.apps.read okta.logs.read okta.policies.read" }
```
Set Private Key JWT values (`OKTA_PRIVATE_KEY`, `OKTA_KEY_ID`) through your secret manager, never in the file.

## Least privilege

| Profile | OAuth scopes | Admin role | Used for |
|---|---|---|---|
| **Read (tiers R/E)** | `okta.logs.read`, `okta.users.read`, `okta.groups.read`, `okta.apps.read`, `okta.policies.read`, `okta.roles.read`, `okta.userRisk.read` (ITP) | Read-only Administrator | Investigation, hunting, dashboards |
| **Response (tier C)** | `okta.users.manage` (sessions, suspend, unsuspend, reset factors), `okta.roles.manage` (remove admin role) | Custom admin role limited to the needed permissions and resource set | Containment, run only after approval |

Use **two separate apps and credentials**. Do not give the MCP server `*.manage` scopes unless you have
client-side gating for the destructive tools listed below.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.signin_logs` | R | `get_logs` (MCP) / `GET /api/v1/logs` | Filter `eventType eq "user.session.start"`; 90-day retention |
| `idp.audit_logs` | R | `get_logs` / `GET /api/v1/logs` | `eventType sw "user.mfa"`, `"group.user_membership"`, `"application.user_membership"`, `"policy."`, `"user.account.privilege"` |
| `idp.get_user` | R | `get_user`, `list_user_groups`, `get_user_profile_attributes` / `GET /api/v1/users/{id}`, `/groups`, `/factors` | Factors via API only |
| `idp.list_privileged` | R | API `GET /api/v1/iam/assignees/users`, `GET /api/v1/users/{userId}/roles` | Not exposed by MCP (`TODO-verify` in newer versions) |
| `user.lookup` | R | `get_user` | Okta profile carries manager, department if mastered from HR |
| `idp.revoke_sessions` | C | API `DELETE /api/v1/users/{userId}/sessions?oauthTokens=true` | No MCP tool |
| `idp.disable_user` | C | API `POST /api/v1/users/{id}/lifecycle/suspend` | Prefer suspend (reversible) over MCP `deactivate_user` |
| `idp.enable_user` | C | API `POST /api/v1/users/{id}/lifecycle/unsuspend` | |
| `idp.reset_credentials` | C | API `POST /api/v1/users/{id}/lifecycle/reset_factors`, `/expire_password` | |
| `idp.remove_role` | C | MCP `remove_user_from_group` / API `DELETE /api/v1/users/{userId}/roles/{roleAssignmentId}` | Group removal can drop app access |
| `cloud.audit_logs` | R | `get_logs` | Okta System Log is the identity plane audit log |

## Tier C/D tools exposed by the MCP server (gate or deny)

Tier C (reversible-ish, approval required): `update_user`, `add_user_to_group`, `remove_user_from_group`,
`update_group`, `activate_application`, `deactivate_application`, `update_application`, `update_policy`,
`activate_policy`, `deactivate_policy`, `update_policy_rule`, `activate_policy_rule`, `deactivate_policy_rule`,
`replace_device_assurance_policy`.

Tier D (hard to reverse): `deactivate_user` (deactivation clears app assignments), `delete_deactivated_user`,
`delete_group`, `delete_application`, `delete_policy`, `delete_policy_rule`, `delete_device_assurance_policy`,
plus every `delete_*`, `replace_*` branding, template and domain tool (not needed for SOC work: deny them).

Claude Code example deny list (`.claude/settings.json`):
```json
{ "permissions": { "deny": ["mcp__okta__delete_*", "mcp__okta__deactivate_user", "mcp__okta__create_*", "mcp__okta__replace_*"],
                   "ask":  ["mcp__okta__update_*", "mcp__okta__add_user_to_group", "mcp__okta__remove_user_from_group", "mcp__okta__activate_*", "mcp__okta__deactivate_*"] } }
```

## Gotchas
- **Retention:** System Log returns at most 90 days. Export to a SIEM for longer hunts.
- **Pagination:** follow the `Link: rel="next"` header; never page manually with `since`/`until`. Polling
  requests (no `until`, `sortOrder=ASCENDING`) always return a `next` link, even when empty.
- **Rate limits:** per-endpoint, per-org buckets; read `X-Rate-Limit-Limit`, `X-Rate-Limit-Remaining`,
  `X-Rate-Limit-Reset`; HTTP 429 with error `E0000047`. `/api/v1/logs` has its own bucket.
- **Query timeout:** 30 s per System Log query; narrow the window or add `filter`.
- **`q` keyword search** is limited to 40 characters per term and all terms must match.
- **Org URL:** `https://<org>.okta.com`, `.oktapreview.com`, `.okta-emea.com` or a custom domain. Okta for
  Government (FedRAMP) uses separate cells (`TODO-verify` domain per tenant).
- `deactivate_user` is not "disable": it removes app assignments. Use the suspend API for containment.
- The MCP README mentions `get_login_failures` in the scope table but not in the tool tables (`TODO-verify`).
