# Cisco Duo integration pack

Status label: **`api`** for blue-team use. A community MCP server exists (`mcp-community`), but it has **no
authentication-log tool** and mostly exposes enrollment/write operations, so the read path for investigations is
the Admin API through `skills/vendors/cisco-duo/scripts/cisco_duo_api.py`.

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Cisco Duo (MFA, Duo SSO,
Trust Monitor, device trust). The operating skill is `skills/vendors/cisco-duo/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Duo Admin API: Authentication Logs v2 | MFA results, factor, reason, access/auth device IP and geo, risk detections |
| Duo Admin API: Activity Logs v2, Administrator Logs, Telephony Logs v2 | Admin changes (bypass, policy, user status), SMS/phone usage |
| Duo Trust Monitor | Anomalous authentications, bypass-status enabled, new device registrations |
| Duo Admin API: Users, Phones, Bypass codes, WebAuthn, Endpoints | User status, MFA devices, bypass-code inventory, device posture |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `duo-mcp` (MSPbotsAIFramework) | community | https://github.com/MSPbotsAIFramework/duo-mcp | streamable HTTP, self-hosted (`POST /mcp`, port 8080) | Duo Admin API ikey/skey/host sent **per request** as headers `X-Duo-Ikey`, `X-Duo-Skey`, `X-Duo-Api-Host` | 2026-12 (0 stars, last push 2026-11; Apache-2.0 per Dockerfile label) |
| Official Duo MCP server | none-known | — | — | — | 2026-12 (Duo's "AI Defense"/MCP docs cover Duo *protecting* MCP servers, not an Admin API server) |

`duo-mcp` tools (copied from its README; 28 tools). Relevant to blue team:

| Tool | Endpoint | State change |
|---|---|---|
| `duo_users_retrieve_users` | `GET /admin/v1/users` | no |
| `duo_users_retrieve_user_by_id` | `GET /admin/v1/users/{user_id}` | no |
| `duo_users_retrieve_phones_by_user_id`, `duo_users_retrieve_hardware_tokens_by_user_id`, `duo_users_retrieve_web_authn_credentials_by_user_id`, `duo_users_retrieve_groups_by_user_id` | per-user MFA devices and groups | no |
| `duo_phones_retrieve_phones`, `duo_phones_retrieve_phone_by_id` | phones | no |
| `duo_logs_administrator_logs` | `GET /admin/v1/logs/administrator` | no |
| `duo_administrators_retrieve_administrators`, `duo_integrations_retrieve_integrations` | admins, integrations | no |
| `duo_users_modify_user` | `POST /admin/v1/users/{user_id}` (status, etc.) | **yes (tier C)** |
| `duo_users_create_bypass_codes_for_user` | creates MFA bypass codes | **yes (treat as D: it is an MFA bypass)** |
| `duo_users_delete_user` | delete user | **yes (D)** |
| `duo_users_disassociate_phone_from_user` | remove MFA device | **yes (C)** |
| `duo_users_create_user`, `duo_users_enroll_user`, `duo_users_associate_*`, `duo_phones_create_phone`, `duo_phones_create_activation_code_via_sms`, `duo_users_send_verification_push`, `duo_users_synchronize_user_from_directory` | provisioning / user-facing | **yes** |

**Community warning:** review the code, pin a commit, run on localhost only, and give it read-only Admin API
credentials. The server receives the **secret key in every request header**; never expose it beyond localhost
and never put it behind a shared gateway you do not control. It has **no auth-log, trust-monitor or
bypass-code-list tool**: use the script for those.

## Setup

Create an **Admin API** application in the Duo Admin Panel (**Applications → Protect an Application → Admin API**,
Owner role required) and grant only the permissions under *Least privilege*.

```bash
export DUO_IKEY=...                                  # integration key (read app)
export DUO_SKEY=...                                  # secret key
export DUO_API_HOST=api-XXXXXXXX.duosecurity.com     # exactly as shown in the Admin Panel
```

### Run the community server (optional)

```bash
git clone https://github.com/MSPbotsAIFramework/duo-mcp && cd duo-mcp
git checkout <reviewed-commit>
MCP_HTTP_HOST=127.0.0.1 uv run duo-mcp          # project script "duo-mcp"; or build the Dockerfile
```

### Claude Code

```bash
claude mcp add --transport http duo http://127.0.0.1:8080/mcp \
  --header "X-Duo-Ikey: ${DUO_IKEY}" --header "X-Duo-Skey: ${DUO_SKEY}" --header "X-Duo-Api-Host: ${DUO_API_HOST}"
```
Or use `mcp.json` from this folder (`.mcp.json` expands `${VAR}` in headers). Tools appear as `mcp__duo__duo_*`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "duo": {
      "type": "remote",
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "X-Duo-Ikey": "{env:DUO_IKEY}",
        "X-Duo-Skey": "{env:DUO_SKEY}",
        "X-Duo-Api-Host": "{env:DUO_API_HOST}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.duo]
url = "http://127.0.0.1:8080/mcp"
env_http_headers = { "X-Duo-Ikey" = "DUO_IKEY", "X-Duo-Skey" = "DUO_SKEY", "X-Duo-Api-Host" = "DUO_API_HOST" }
```
(`env_http_headers` maps header → environment variable name in recent Codex versions; `TODO-verify` for yours.)

## Least privilege

**Read application (tiers R/E):** `Grant read log` (authentication, administrator, telephony, offline logs),
`Grant resource - Read` (users, phones, bypass-code metadata, endpoints, groups), `Grant read information`.
Trust Monitor events require the same read app with Trust Monitor enabled in the account (`TODO-verify`
whether a specific permission is required beyond `Grant read log`).

**Response application (tiers C/D), separate ikey/skey:** `Grant resource - Write` only. It can set user status
(`disabled`, `locked out`, `active`), delete bypass codes and remove phones. **Do not** grant
`Grant administrators - Write`, `Grant applications` or `Grant settings` to agents.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `idp.signin_logs` | R | API `GET /admin/v2/logs/authentication` | 180-day window, 2-minute delay; filters: users, applications, results, reasons, factors, event_types, groups, assessment, detections |
| `idp.audit_logs` | R | `duo_logs_administrator_logs`; API `GET /admin/v1/logs/administrator`, `GET /admin/v2/logs/activity` | Bypass enabled, user status changes, policy edits, admin logins |
| `idp.get_user` | R | `duo_users_retrieve_users` (`username`), `duo_users_retrieve_user_by_id`, `duo_users_retrieve_phones_by_user_id`; API `GET /admin/v1/users`, `GET /admin/v1/users/{id}/bypass_codes` | Status, MFA devices, last login, bypass codes (metadata only) |
| `idp.list_privileged` | R | `duo_administrators_retrieve_administrators` | Duo admins and roles (Duo console only) |
| `siem.get_alert` | R | API `GET /admin/v1/trust_monitor/events` | Trust Monitor security events (`auth`, `bypass_status_enabled`, `device_registration`) |
| `asset.lookup` | R | API `GET /admin/v1/endpoints`, `/endpoints/{epkey}` | Device posture (OS, browser, encryption, firewall, management) |
| `idp.disable_user` / `idp.enable_user` | C | `duo_users_modify_user`; API `POST /admin/v1/users/{id}` `status=disabled` / `locked out` / `active` | `disabled` cannot be set via API for AD/Entra-synced users: use `locked out` |
| `idp.reset_credentials` | C | `duo_users_disassociate_phone_from_user`; API `DELETE /admin/v1/users/{id}/phones/{phone_id}`, `DELETE /admin/v1/bypass_codes/{id}` | Remove attacker-enrolled device; delete bypass codes |
| `idp.revoke_sessions` | C | manual | No session revocation endpoint confirmed in the Admin API; revoke at the IdP/SSO |

## Tier C/D actions exposed by the MCP server (gate or deny)

Deny on SOC agents unless a playbook covers it: `duo_users_modify_user`, `duo_users_delete_user`,
`duo_users_create_bypass_codes_for_user`, `duo_users_disassociate_phone_from_user`, `duo_users_create_user`,
`duo_users_enroll_user`, `duo_users_associate_group_with_user`, `duo_users_associate_hardware_token_with_user`,
`duo_users_associate_phone_with_user`, `duo_phones_create_phone`, `duo_phones_create_activation_code_via_sms`,
`duo_users_send_verification_push`, `duo_users_synchronize_user_from_directory`.
Creating bypass codes and setting a user to `bypass` status **disable MFA**: never allow an agent to do it.

## Gotchas

- **Signing:** every request is HMAC-signed (v5 SHA-512 recommended; v2 SHA-1 legacy). Clock skew breaks it: keep NTP.
- **Log windows:** v2 auth/activity logs need `mintime`/`maxtime` in **milliseconds**; data appears with a 2-minute
  delay; max 180 days back. Admin logs v1 use `mintime` in **seconds**.
- **Pagination:** v2 logs use `next_offset` (`"<ms>,<txid>"`), `limit` ≤ 1000. v1 resources use `offset`/`limit`
  (users ≤ 300, others ≤ 500) and `metadata.next_offset`. Trust Monitor: `limit` ≤ 200, `offset`.
- **Rate limits:** HTTP 429 with code `42901`. Bulk endpoints: 50 calls/min. Log endpoint limits are lower than
  resource endpoints (`TODO-verify` exact values); poll logs no more than about once a minute.
- **Plan gating:** risk fields (`adaptive_trust_assessments`, `detections`, `access_device` posture) need Duo
  Premier/Advantage; Trust Monitor needs Advantage/Premier (`TODO-verify` for your edition).
- Regional/federal: the API host comes from the Admin Panel (Duo Federal uses its own hosts); use it verbatim.
