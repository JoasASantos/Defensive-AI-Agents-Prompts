# Google Workspace: integration pack

Status: `mcp-community` for admin/audit data (official Google MCP servers cover end-user data only) + `api`

## Products covered
- Admin SDK **Reports API** (audit activity: `login`, `admin`, `drive`, `gmail`, `token`, `saml`, `user_accounts`,
  `groups`, `rules`, `context_aware_access`, `chrome` and more).
- Admin SDK **Directory API** (users, groups, OAuth tokens, sign-out, suspend).
- **Alert Center API** (Google-generated security alerts: suspicious login, government-backed attack,
  phishing reclassification, device compromise, DLP rule matches, and so on).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Google Workspace MCP servers (Gmail, Drive, Docs, Sheets, People, Calendar...) | official (Google), remote | https://developers.google.com/workspace/guides/configure-mcp-servers | remote HTTP | user OAuth | 2026-12 |
| `gwsadm-mcp` | community (maintainer: shigechika; new project, very low adoption signal: 0 stars at check time) | https://github.com/shigechika/gwsadm-mcp | stdio (`gwsadm-mcp`, `pip install gwsadm-mcp`) | service account with domain-wide delegation impersonating an audit admin | 2026-12 |
| `google_workspace_mcp` | community (maintainer: taylorwilsdon) | https://github.com/taylorwilsdon/google_workspace_mcp | stdio / streamable HTTP | user OAuth | 2026-12 |

- The **official** Google servers act as the signed-in user on their own mailbox/Drive. They do **not**
  expose Admin SDK Reports, Directory admin operations or Alert Center (checked 2026-12), so they do not
  satisfy SOC capabilities beyond the analyst's own data. Not mapped below.
- `google_workspace_mcp` is also end-user scoped (Gmail, Drive, Calendar...). Not mapped below.
- `gwsadm-mcp` tools (from its README, checked 2026-12): `health_check`, `login_audit`, `gmail_usage_report`,
  `gmail_user_usage`, `gmail_log_search`, `suspended_accounts`, `get_user`, `user_oauth_tokens`,
  `sign_out_user`, `user_activity`, `ip_activity`, `compromise_sweep`, `drive_external_sharing`,
  `drive_doc_activity`, `shared_drive_membership_changes`, `admin_actions`, `workspace_status`,
  `gmail_message_trace`, `dmarc_rua_summary`, `group_delivery_policy`, `list_group_members`, `daily_brief`,
  `daily_brief_start`, `daily_brief_result`.
  Config: `GWSADM_CONFIG` (default `~/.config/gwsadm-mcp/config.ini`), `GWSADM_ENABLE_SIGN_OUT` (unset = sign-out disabled).

> **Community server warning:** `gwsadm-mcp` is young and has little public review. Read the code, pin a
> version (`pip install gwsadm-mcp==<version>`), keep `GWSADM_ENABLE_SIGN_OUT` unset unless you gate the tool,
> and grant the service account only the read-only scopes. Alert Center is not covered by it: use the script.

## Setup

1. Google Cloud project → enable Admin SDK API and Alert Center API → create a service account and key (or
   use workload identity federation).
2. Admin console → Security → Access and data control → API controls → Domain-wide delegation: add the
   service account client ID with the read scopes below.
3. Create a dedicated admin with a custom role limited to Reports, Users read and Alert Center view; the
   service account impersonates it.

### Claude Code
```bash
claude mcp add gws-admin -- gwsadm-mcp
```
### OpenCode (`opencode.json`)
```json
{ "mcp": { "gws-admin": { "type": "local", "command": ["gwsadm-mcp"], "environment": { "GWSADM_CONFIG": "{env:GWSADM_CONFIG}" } } } }
```
### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.gws-admin]
command = "gwsadm-mcp"
env = { GWSADM_CONFIG = "/secure/path/gwsadm-mcp/config.ini" }
```

## Least privilege

| Profile | OAuth scopes (domain-wide delegation) | Admin role | Used for |
|---|---|---|---|
| **Read (R/E)** | `https://www.googleapis.com/auth/admin.reports.audit.readonly`, `.../admin.reports.usage.readonly`, `.../admin.directory.user.readonly`, `.../admin.directory.group.readonly`, `.../apps.alerts` (Alert Center; no read-only variant documented, `TODO-verify`) | Custom role: Reports, Users read, Alert Center view | Investigation, hunting, dashboards |
| **Response (C)** | `.../admin.directory.user.security` (sign-out, revoke OAuth tokens, `TODO-verify` for backup codes), `.../admin.directory.user` (suspend/unsuspend, force password change) | Custom role: User Management (security settings) | Containment after approval |

Use two service accounts (or two DWD client IDs) for read and response. Note that `gwsadm-mcp` requests
`admin.directory.user.security` (needed for its token listing and sign-out) and `gmail.readonly`; review
whether you accept that for the read profile.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.signin_logs` | R | `login_audit`, `ip_activity` (gwsadm-mcp) / API `activities.list` app `login` | events `login_success`, `login_failure`, `login_challenge`, `suspicious_login` |
| `idp.audit_logs` | R | `admin_actions` / API app `admin`, `user_accounts`, `token` | 2SV changes, password changes, OAuth grants |
| `idp.get_user` | R | `get_user`, `user_oauth_tokens` / Directory `users.get`, `tokens.list` | |
| `idp.list_privileged` | R | API `users.list?query=isAdmin=true` and `roleAssignments.list` | `TODO-verify` role scopes |
| `user.lookup` | R | `get_user` | org unit, manager via `relations` |
| `email.search` | R | `gmail_log_search`, `gmail_message_trace` / Reports app `gmail` | metadata only |
| `cloud.audit_logs` | R | API Reports apps `admin`, `drive`, `token`, `saml` | |
| `dlp.incidents` | R | API Alert Center (DLP rule alerts) / Reports app `rules` | |
| `case.search` | R | API Alert Center `alerts.list` | Google security alerts |
| `idp.revoke_sessions` | C | `sign_out_user` (gwsadm-mcp, disabled by default) / API `POST users/{userKey}/signOut` | |
| `idp.disable_user` / `idp.enable_user` | C | API `PATCH users/{userKey}` `{"suspended": true|false}` | |
| `idp.reset_credentials` | C | API `PATCH users/{userKey}` `{"changePasswordAtNextLogin": true}` + manual password reset | |
| `idp.remove_role` | C | API `DELETE roleassignments/{id}` (`TODO-verify`) / manual | |

## Tier C/D tools exposed by MCP servers
- `gwsadm-mcp`: `sign_out_user` (tier C). It is inert unless `GWSADM_ENABLE_SIGN_OUT` is set. Gate it:
  `{"permissions": {"ask": ["mcp__gws-admin__sign_out_user"]}}`.
- End-user servers (official, taylorwilsdon) expose send/modify/delete for mail and files: do not connect them
  to SOC agents.

## Gotchas
- **Lag:** Reports data arrives with a delay from minutes to hours depending on the application
  (`TODO-verify` current lag table: https://support.google.com/a/answer/7061566).
- **Retention:** about 6 months for most activity logs (`TODO-verify` per application). Export to BigQuery
  or a SIEM for longer hunts.
- **Quotas:** per-project Admin SDK quotas; HTTP 429 / 403 `rateLimitExceeded` → exponential backoff.
- **Auth:** DWD requires an RS256-signed JWT; the stdlib script takes a ready-made token (`GWS_ACCESS_TOKEN`).
- Gmail log events in the Reports API carry metadata, not bodies; Gmail log search in BigQuery is richer.
- Alert Center API is `v1beta1`.
