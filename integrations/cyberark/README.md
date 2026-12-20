# CyberArk integration pack (Privilege Cloud / PAM Self-Hosted / Identity)

Status label: **`mcp-community`** (Privilege Cloud) · **`api`** for live-session termination, users and audit

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to CyberArk (Idira) privileged
access products. The operating skill is `skills/vendors/cyberark/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Privilege Cloud (Identity Security Platform Shared Services) | Privileged accounts, safes and safe members, platforms, applications, PSM session monitoring, credential rotation |
| PAM Self-Hosted (PVWA / Vault / PSM / CPM) | Same REST API (`/PasswordVault/API`) on-premises; Vault audit via syslog to the SIEM |
| Privileged Threat Analytics (PTA) / Identity Security Intelligence | Privileged-account risk alerts (read in the SIEM or console; API `TODO-verify`) |
| CyberArk Identity (Workforce) | Users, MFA, sign-on events (API `TODO-verify`; use the SIEM or console) |
| Secure Cloud Access (SCA) | Just-in-time cloud access (commercial MCP server, see below) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `mcp-privilege-cloud` (aaearon) | community (MIT, built on CyberArk's `ark-sdk-python`) | https://github.com/aaearon/mcp-privilege-cloud | stdio (default); streamable-http (`MCP_TRANSPORT`, required for per-user OAuth mode) | Service account: `CYBERARK_CLIENT_ID`, `CYBERARK_CLIENT_SECRET`; optional per-user OAuth: `CYBERARK_IDENTITY_TENANT_URL`, `CYBERARK_OAUTH_CLIENT_ID`, `CYBERARK_OAUTH_CLIENT_SECRET` | 2026-12 (11 stars, 5 forks) |
| `cyberark-mcp` (schwarztim) | community (PAM Self-Hosted) | https://lobehub.com/en/mcp/schwarztim-cyberark-mcp (listing; repository `TODO-verify`) | `TODO-verify` | Env vars for base URL and credentials (`TODO-verify` names) | 2026-12 |
| CyberArk SCA MCP Server | official, commercial (AWS Marketplace "AI Agents and Tools") | https://www.businesswire.com/news/home/20250716008339/en/ (announcement; no public repo found) | `TODO-verify` | `TODO-verify` | 2026-12 (cloud JIT access, not PAM investigation) |

**Community server warning:** review the code, pin a commit (`uvx --from git+https://github.com/aaearon/mcp-privilege-cloud.git@<commit>`),
run with a dedicated least-privilege service account, and deny every write tool in the client.

**Tools in `mcp-privilege-cloud`** (copied from the README, 2026-12; read vs write inferred from names and marked
so, verify with `tools/list`):
- Accounts, read: `list_accounts`, `get_account_details`, `search_accounts`, `filter_accounts_by_platform_group`,
  `filter_accounts_by_environment`, `filter_accounts_by_management_status`, `group_accounts_by_safe`,
  `group_accounts_by_platform`, `analyze_account_distribution`, `search_accounts_by_pattern`, `count_accounts_by_criteria`
- Accounts, write: `create_account`, `update_account`, `delete_account`, `change_account_password`,
  `set_next_password`, `reconcile_account_password`, `verify_account_password` (triggers a CPM verify)
- Safes, read: `list_safes`, `get_safe_details`, `list_safe_members`, `get_safe_member_details`
- Safes, write: `add_safe`, `update_safe`, `delete_safe`, `add_safe_member`, `update_safe_member`, `remove_safe_member`
- Platforms, read: `list_platforms`, `get_platform_details`, `export_platform`, `get_platform_statistics`, `get_target_platform_statistics`
- Platforms, write: `import_platform_package`, `duplicate_target_platform`, `activate_target_platform`, `deactivate_target_platform`, `delete_target_platform`
- Applications, read: `list_applications`, `get_application_details`, `list_application_auth_methods`, `get_application_auth_method_details`, `get_applications_stats`
- Applications, write: `add_application`, `delete_application`, `add_application_auth_method`, `delete_application_auth_method`
- Session monitoring, read: `list_sessions`, `list_sessions_by_filter`, `get_session_details`, `count_sessions`, `list_session_activities`, `get_session_statistics`

No password-retrieval tool is listed. Live-session **terminate** is not in the server: use the API script.

## Setup

### Claude Code
```bash
claude mcp add cyberark \
  -e CYBERARK_CLIENT_ID='${CYBERARK_CLIENT_ID}' -e CYBERARK_CLIENT_SECRET='${CYBERARK_CLIENT_SECRET}' \
  -- uvx --from git+https://github.com/aaearon/mcp-privilege-cloud.git@<pinned-commit> mcp-privilege-cloud
```
Or merge `integrations/cyberark/mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "cyberark": {
      "type": "local",
      "command": ["uvx", "--from", "git+https://github.com/aaearon/mcp-privilege-cloud.git@<pinned-commit>", "mcp-privilege-cloud"],
      "environment": {
        "CYBERARK_CLIENT_ID": "{env:CYBERARK_CLIENT_ID}",
        "CYBERARK_CLIENT_SECRET": "{env:CYBERARK_CLIENT_SECRET}"
      },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.cyberark]
command = "uvx"
args = ["--from", "git+https://github.com/aaearon/mcp-privilege-cloud.git@<pinned-commit>", "mcp-privilege-cloud"]
env = { CYBERARK_CLIENT_ID = "<service-account>", CYBERARK_CLIENT_SECRET = "<from-vault>" }
```

## Least privilege

Authentication for Privilege Cloud is an **Identity service user** (OAuth2 client credentials to
`https://<tenant>.id.cyberark.cloud/oauth2/platformtoken`). Authorization is **Safe membership** plus Vault
authorizations, so least privilege is built per Safe.

| Use | Credential | Grants |
|---|---|---|
| Read (tier R) | `svc-soc-read` | Safe member with **List accounts**, **View Safe members**, **View audit log** on the in-scope Safes (no *Use/Retrieve accounts*); **Audit Users** vault authorization for `/Users`; PSM monitoring read (Auditors group) for sessions |
| Response (tier C) | `svc-soc-response`, separate, vaulted | **Initiate CPM account management operations** on in-scope Safes (rotate/reconcile); member of **PSMLiveSessionTerminators** (or the group in *Terminating Live Sessions Users and Groups*); **Activate users** only if unsuspend is needed |
| Never for agents | — | Privilege Cloud Administrators, *Manage Safe*, *Manage Safe members*, *Retrieve accounts*, *Use accounts*, platform/application management |

Do not use a *Privilege Cloud Administrators* service account for the agent even though vendor guides suggest it
for full API access.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.list_privileged` | R | `list_accounts`, `search_accounts`, `get_account_details`, `list_safe_members`, `group_accounts_by_safe` | Who can use which privileged account; API `GET /Accounts` |
| `idp.get_user` | R | api `GET /PasswordVault/API/Users?search=` | Vault users (script `users`); Identity users `TODO-verify` |
| `idp.audit_logs` | R | `list_sessions`, `get_session_details`, `list_session_activities` · SIEM (Vault syslog) | PSM session activity and Vault audit (retrieve password, safe member changes) |
| `idp.signin_logs` | R | manual / SIEM | Vault and Identity logons via syslog/SIEM; Audit API `TODO-verify` |
| `idp.revoke_sessions` | C | api `POST /PasswordVault/API/LiveSessions/{SessionGuid}/Terminate` | Terminate an active PSM session (script `terminate-session`) |
| `idp.reset_credentials` | C | `change_account_password`, `reconcile_account_password` · api `POST /Accounts/{id}/Change` | Rotate a privileged credential after exposure |
| `idp.remove_role` | C | `remove_safe_member` | Remove a user/group from a Safe |
| `idp.disable_user` / `idp.enable_user` | C | manual (console / Identity admin) · api `POST /Users/{id}/Activate` re-enables only users suspended after failed logons | Disable endpoint `TODO-verify` |
| `siem.search` | R | manual | Vault CEF/syslog, PTA alerts; see queries.md |

## Tier C/D actions the server exposes (gate or deny)

| Tool | Tier | Notes |
|---|---|---|
| `change_account_password`, `reconcile_account_password`, `verify_account_password` | C | Rotation can break services that use the credential; check dependencies |
| `set_next_password` | D | Sets a caller-chosen value: deny |
| `create_account`, `update_account` | C | Could add a backdoor account to a Safe: deny |
| `delete_account`, `delete_safe`, `delete_target_platform`, `delete_application`, `delete_application_auth_method` | D | Deny |
| `add_safe`, `update_safe`, `add_safe_member`, `update_safe_member` | C | **Privilege grant** (T1098): deny for agents |
| `remove_safe_member` | C | Allowed only with approval (containment) |
| `import_platform_package`, `duplicate_target_platform`, `activate_target_platform`, `deactivate_target_platform` | C | Deny |
| `add_application`, `add_application_auth_method` | C | Deny |

Claude Code deny example: `"deny": ["mcp__cyberark__create_*", "mcp__cyberark__update_*", "mcp__cyberark__delete_*", "mcp__cyberark__add_*", "mcp__cyberark__set_next_password", "mcp__cyberark__import_*", "mcp__cyberark__duplicate_*", "mcp__cyberark__activate_*", "mcp__cyberark__deactivate_*"]`.

## Gotchas
- **Base URLs:** Privilege Cloud Gen 2 `https://<subdomain>.privilegecloud.cyberark.cloud/PasswordVault/API`;
  Gen 3 (recommended) `https://<subdomain>.privilegecloud.cyberark.cloud/api` (paths `TODO-verify`).
  Self-hosted: `https://<PVWA>/PasswordVault/API`.
- **Token lifetime** of the platform token is short (example 900 s): refresh per run.
- `GET /Accounts`: `limit` max 1000 (default 50), `offset` paging; filter syntax differs (`eq` in Privilege
  Cloud, only AND; self-hosted also OR). No spaces, `+`, `&`, `%` inside values. Returned count capped by
  PVWA `MaxDisplayedRecords`.
- **Terminate** requires the caller in *Terminating Live Sessions Users and Groups* (default `PSMLiveSessionTerminators`)
  and `AllowPSMNotifications` enabled; use the `SessionGuid` from `GET /LiveSessions`.
- `Users/{id}/Activate` only clears a suspension after failed logons; it does not enable an inactive user.
- The docs site moved to "Idira" branding (docs.cyberark.com); old deep links may 404.
- Vault audit is best consumed from the SIEM (syslog CEF). Retention in the Vault audit is tenant-configured.
