# Microsoft Entra ID: integration pack

Status: `mcp-official` (Microsoft MCP Server for IT Admins / Enterprise, Graph-backed) + `api` (Microsoft Graph)

## Products covered
- Microsoft Entra ID: sign-in logs, directory audit logs, users, groups, directory roles, app registrations,
  service principals and OAuth consents, Conditional Access, authentication methods.
- Entra ID Protection (P2): risky users, risk detections, risky service principals.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Microsoft MCP Server for IT Admins (formerly "for Enterprise", preview) | official (Microsoft) | https://github.com/microsoft/EnterpriseMCP · docs https://learn.microsoft.com/graph/mcp-server/overview | remote streamable HTTP `https://mcp.svc.cloud.microsoft/admin` (old `/enterprise` endpoint deprecated) | Entra OAuth, **delegated permissions only**; admin consent on first sign-in | 2026-12 |
| Lokka | community (maintainer: Merill Fernando, ~320 stars) | https://github.com/merill/lokka | stdio (`npx -y @merill/lokka`) | interactive, client secret, certificate or supplied token | 2026-12 |

Tools (copied from the READMEs, checked 2026-12):
- **IT Admins server:** `microsoft_graph_suggest_queries`, `microsoft_graph_get`, `microsoft_graph_list_properties`,
  `microsoft_graph_post`, `microsoft_graph_put`, `microsoft_graph_patch`, `microsoft_graph_delete`, `request_access`.
  The write tools ask the user for confirmation (elicitation) and need a client that supports MCP protocol
  version 2026-07-28; the Learn docs for the earlier preview describe it as read-only. Limit: 100 requests/min/user.
  Global cloud only. Calls are visible in Microsoft Graph activity logs.
- **Lokka:** `Lokka-Microsoft` (generic Graph/Azure RM call), `set-access-token`, `get-auth-status`, `add-graph-permission`.

> **Community server warning (Lokka):** review the code, pin a version (`@merill/lokka@<version>`), run it with an
> app registration that holds read-only Graph permissions, and remember the single generic tool can call any
> Graph method the token allows, including writes.

## Setup

### Claude Code
```bash
# Official server (OAuth in the browser; Claude Code supports CIMD so no app registration is needed)
claude mcp add --transport http entra https://mcp.svc.cloud.microsoft/admin
# then run /mcp → entra → sign in. The first sign-in in a tenant must be an admin, to grant consent.
```

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "entra": { "type": "remote", "url": "https://mcp.svc.cloud.microsoft/admin", "oauth": { "clientId": "{env:ENTRA_MCP_CLIENT_ID}" } }
  }
}
```
Clients without CIMD need your own app registration (public client, redirect URI under "Mobile and desktop
applications") with `MCP.Server.Access`, `User.Read` and the Graph permissions below. The OpenCode `oauth`
block shape is `TODO-verify` against your OpenCode version.

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.entra]
url = "https://mcp.svc.cloud.microsoft/admin"
# Codex remote OAuth support varies by version (TODO-verify); otherwise use Lokka over stdio:
[mcp_servers.lokka]
command = "npx"
args = ["-y", "@merill/lokka"]
env = { TENANT_ID = "<tenant-guid>", CLIENT_ID = "<app-id>", USE_CERTIFICATE = "true", CERTIFICATE_PATH = "/secure/path/cert.pem" }
```

## Least privilege

The official server is delegated: effective rights = Graph permissions consented **and** the signed-in
user's Entra role. Give analysts **Security Reader** or **Global Reader** for investigation.

| Profile | Graph permissions (application or delegated) | Entra role (delegated) | Used for |
|---|---|---|---|
| **Read (R/E)** | `AuditLog.Read.All`, `Directory.Read.All` (or `User.Read.All` + `Group.Read.All`), `IdentityRiskyUser.Read.All`, `IdentityRiskEvent.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `UserAuthenticationMethod.Read.All`, `Application.Read.All`, `DelegatedPermissionGrant.Read.All`(`TODO-verify` name in your tenant; `Directory.Read.All` also covers grants) | Security Reader / Global Reader / Reports Reader | Investigation, hunting, dashboards |
| **Response (C)** | `User.RevokeSessions.All`, `User.EnableDisableAccount.All` + `User.Read.All`, `IdentityRiskyUser.ReadWrite.All`, `UserAuthenticationMethod.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` (role removal: high impact) | Security Operator / User Administrator / Privileged Role Administrator (only for role removal), via PIM | Containment after approval |

Use separate app registrations (read and response). Prefer certificate credentials over client secrets.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.signin_logs` | R | `microsoft_graph_get` → `GET /auditLogs/signIns` | Always filter by `createdDateTime`; non-interactive sign-ins are in beta `signIns` with `signInEventTypes` (`TODO-verify`) |
| `idp.audit_logs` | R | `microsoft_graph_get` → `GET /auditLogs/directoryAudits` | role grants, consents, MFA registration |
| `idp.get_user` | R | `microsoft_graph_get` → `/users/{id}`, `/memberOf`, `/authentication/methods` | |
| `idp.list_privileged` | R | `microsoft_graph_get` → `/roleManagement/directory/roleAssignments?$expand=principal` | include PIM eligible: `/roleEligibilitySchedules` |
| `user.lookup` | R | `/users/{id}?$select=department,jobTitle,employeeType` + `/manager` | |
| `cloud.audit_logs` | R | `/auditLogs/directoryAudits` | Entra plane |
| `cloud.iam_policies` | R | `/identity/conditionalAccess/policies` | CA coverage gaps |
| `idp.revoke_sessions` | C | `microsoft_graph_post` → `POST /users/{id}/revokeSignInSessions` | delay of a few minutes |
| `idp.disable_user` / `idp.enable_user` | C | `microsoft_graph_patch` → `PATCH /users/{id}` `{"accountEnabled": false|true}` | combine with revoke |
| `idp.reset_credentials` | C | `POST /identityProtection/riskyUsers/confirmCompromised` (raises risk → CA forces reset) or manual password reset | password reset via Graph needs delegated rights (`TODO-verify` for app-only) |
| `idp.remove_role` | C | `microsoft_graph_delete` → `DELETE /roleManagement/directory/roleAssignments/{id}` | |

## Tier C/D tools exposed by MCP servers (gate or deny)
- IT Admins server: `microsoft_graph_post`, `microsoft_graph_patch`, `microsoft_graph_put` (tier C or D
  depending on the call), `microsoft_graph_delete` (treat as **tier D**: deletes users, apps, role
  assignments). Server-side elicitation asks for confirmation, but also add client rules:
  ```json
  { "permissions": { "ask": ["mcp__entra__microsoft_graph_post", "mcp__entra__microsoft_graph_patch", "mcp__entra__microsoft_graph_put"],
                     "deny": ["mcp__entra__microsoft_graph_delete"] } }
  ```
- Lokka: `Lokka-Microsoft` can perform any method; gate the whole tool with `ask`, or give Lokka read-only
  application permissions only.

## Gotchas
- **Retention:** sign-in and audit logs 30 days with P1/P2 (7 days on Free). Use Log Analytics / Sentinel
  (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`) for longer windows.
- **Throttling:** Graph returns 429 with `Retry-After`; the reports endpoints have tighter limits. The
  official MCP server is capped at 100 requests/min/user.
- **Licensing:** Identity Protection APIs (risky users, risk detections) need Entra ID P2.
- **National clouds:** Graph hosts `graph.microsoft.us` (GCC High / L4), `dod-graph.microsoft.us` (L5),
  `microsoftgraph.chinacloudapi.cn` (21Vianet); login hosts differ. The official MCP server is global only.
- `appliedConditionalAccessPolicies` is omitted unless the caller can read CA data (`Policy.Read.All`).
- `revokeSignInSessions` does not revoke sessions for external (guest) users and does not kill
  already-issued access tokens (up to ~1 h) unless Continuous Access Evaluation applies.
