# Abnormal Security (Abnormal AI): integration pack

Status: `mcp-community` (two reviewed candidates) + `api` (Abnormal Client REST API v1, official OpenAPI spec, scripted)

## Products covered
- **Inbound Email Security**: Threat Log (threats, messages, links, attachments), remediation / unremediation,
  message search and search-based remediation.
- **Account Takeover Protection**: Abnormal cases (ATO), case analysis and timeline, case actions.
- **AI Security Mailbox** (formerly Abuse Mailbox): user-reported campaigns, unanalyzed reports.
- **Vendor Email Compromise**: vendors, vendor activity, vendor cases.
- **Detection 360** (misclassification reports), employee profile / identity (Genome) / logins, portal audit logs,
  URL rewrite click events, aggregations for dashboards.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `mcp-server-abnormal` (binary `abnormal-mcp`, image `ghcr.io/gregdog/mcp-server-abnormal`) | community (maintainer: GregDog; Go; v1.1.0; Apache-2.0; 0 stars, active Dec 2026; states it is not an official Abnormal product) | https://github.com/GregDog/mcp-server-abnormal | stdio (default) or loopback Streamable HTTP | `ABNORMAL_API_TOKEN` bearer; `ABNORMAL_BASE_URL` (US/EU/FedRAMP) | 2026-12 |
| `abnormal-mcp` (npm `@wyre-ai/abnormal-mcp`) | community (maintainer: WYRE-AI / WYRE Technology, MSP-focused; TypeScript; 0 stars, active Dec 2026; Apache-2.0) | https://github.com/WYRE-AI/abnormal-mcp | stdio or HTTP (`CONDUIT_S2S_SECRET` HMAC) | `ABNORMAL_API_TOKEN` | 2026-12 |
| Official Abnormal MCP server | none-known | Abnormal's blog describes an internal developer MCP server only | n/a | n/a | 2026-12 |

**Recommended:** GregDog `mcp-server-abnormal`, because it is **read-only by default**: response tools only register
with `ABNORMAL_ALLOW_RESPONSE=true` and evidence download only with `ABNORMAL_ALLOW_EVIDENCE_DOWNLOAD=true`, and response
tools require a `confirm: true` preview step. It has no built-in authentication on HTTP: use stdio.

> **Community server warning.** Review the code, pin a release tag or image digest, build from source if you can,
> and give the agent its own Abnormal API token. Both servers are new (few stars). Tool names below were copied
> from each README (checked 2026-12); confirm with `/mcp` or `tools/list`.

### GregDog `mcp-server-abnormal` tools
| Area | Tools | Tier |
|---|---|---|
| Threats | `abnormal_threats_list`, `abnormal_threat_get`, `abnormal_threat_action_get`, `abnormal_threat_links_list`, `abnormal_threat_attachments_list` | R |
| Search | `abnormal_search_messages`, `abnormal_search_activities_list`, `abnormal_search_activity_get` | R |
| Messages | `abnormal_message_remediation_history` | R |
| AI Security Mailbox | `abnormal_mailbox_campaigns_list`, `abnormal_mailbox_campaign_get`, `abnormal_mailbox_unanalyzed_list` | R |
| Employees | `abnormal_employee_get`, `abnormal_employee_identity_get`, `abnormal_employee_logins_list` | R |
| ATO cases | `abnormal_cases_list`, `abnormal_case_get`, `abnormal_case_analysis_get`, `abnormal_case_action_get` | R |
| Vendors | `abnormal_vendors_list`, `abnormal_vendor_get`, `abnormal_vendor_activity_list`, `abnormal_vendor_cases_list`, `abnormal_vendor_case_get` | R |
| Detection 360 / URL / audit | `abnormal_detection360_reports_list`, `abnormal_url_rewrite_clicks_list`, `abnormal_audit_logs_list` | R |
| Evidence (opt-in) | `abnormal_message_eml_get`, `abnormal_search_message_eml_get`, `abnormal_message_attachment_get`, `abnormal_message_attachment_download`, `abnormal_search_attachment_download` | R (sensitive: message content) |
| Response (opt-in) | `abnormal_search_remediate`, `abnormal_threat_remediate`, `abnormal_case_update`, `abnormal_detection360_report_submit` | **D / D / R\* / R\*** |

### WYRE-AI `abnormal-mcp` tools
`abnormal_navigate`, `abnormal_back`, `abnormal_status`, `abnormal_threats_list`, `abnormal_threats_get`,
`abnormal_messages_list`, `abnormal_messages_get`, `abnormal_remediation_manage` (**D**: triggers remediation),
`abnormal_abuse_list`, `abnormal_cases_list`, `abnormal_cases_get`. Navigate pattern: call `abnormal_navigate` first.

## Setup

Create an API token in the Abnormal portal (Settings → Integrations → Abnormal REST API). Tokens inherit the
permissions of the creating account / role (`TODO-verify` whether per-token scoping exists in your tenant):
create the agent's token from a read-only role where possible, and a separate token for response.

### Claude Code (GregDog server, binary built from source or released)
```bash
claude mcp add abnormal \
  -e ABNORMAL_API_TOKEN="$ABNORMAL_API_TOKEN" \
  -e ABNORMAL_BASE_URL=https://api.abnormalplatform.com/v1 \
  -- docker run --rm -i -e ABNORMAL_API_TOKEN -e ABNORMAL_BASE_URL ghcr.io/gregdog/mcp-server-abnormal serve
```
or merge `mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "abnormal": {
      "type": "local",
      "command": ["docker", "run", "--rm", "-i", "-e", "ABNORMAL_API_TOKEN", "-e", "ABNORMAL_BASE_URL",
                  "ghcr.io/gregdog/mcp-server-abnormal", "serve"],
      "environment": {
        "ABNORMAL_API_TOKEN": "{env:ABNORMAL_API_TOKEN}",
        "ABNORMAL_BASE_URL": "https://api.abnormalplatform.com/v1"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.abnormal]
command = "docker"
args = ["run", "--rm", "-i", "-e", "ABNORMAL_API_TOKEN", "-e", "ABNORMAL_BASE_URL", "ghcr.io/gregdog/mcp-server-abnormal", "serve"]
env = { ABNORMAL_BASE_URL = "https://api.abnormalplatform.com/v1" }
env_vars = ["ABNORMAL_API_TOKEN"]
disabled_tools = ["abnormal_search_remediate", "abnormal_threat_remediate"]
```
Leave `ABNORMAL_ALLOW_RESPONSE` and `ABNORMAL_ALLOW_EVIDENCE_DOWNLOAD` unset for the default (read-only) agent.

### WYRE-AI alternative
```bash
claude mcp add abnormal-wyre -e ABNORMAL_API_TOKEN="$ABNORMAL_API_TOKEN" -- npx -y @wyre-ai/abnormal-mcp
```
Deny `abnormal_remediation_manage` in client permissions.

### API script (no MCP)
```bash
export ABNORMAL_API_TOKEN=...
python3 skills/vendors/abnormal-security/scripts/abnormal_security_api.py threats --since 24h
```

## Least privilege
| Profile | Credential | Notes |
|---|---|---|
| Read (R/E) | API token from a read-only portal role (`TODO-verify` role names) | Threats, cases, search, mailbox, vendors, employee |
| Evidence | Same token, but only enable EML/attachment download for named analysts | Message content is sensitive (PII, legal) |
| Response (C/D) | **Separate** token used only by an approved playbook or analyst | Threat remediate/unremediate, search remediate, case actions |

## Capability map
| Capability | Tier | MCP tool (GregDog) / API | Notes |
|---|---|---|---|
| `email.search` | R | `abnormal_search_messages`, `abnormal_threats_list`; API `POST /search`, `GET /threats` | `/search` covers all mail, `/threats` only detected attacks |
| `email.get_message` | R | `abnormal_threat_get`, `abnormal_threat_links_list`, `abnormal_threat_attachments_list`; `abnormal_message_eml_get` (opt-in); API `GET /threats/{id}`, `GET /messages/{id}/download` | |
| `proxy.logs` | R | `abnormal_url_rewrite_clicks_list`; API `GET /url-rewrite/clicked-events` | Click / click-through events on rewritten links |
| `case.search` / `case.get` | R | `abnormal_cases_list`, `abnormal_case_get`, `abnormal_case_analysis_get`; API `/cases`, `/cases/{id}`, `/cases/{id}/analysis` | ATO cases |
| `case.update` | R* | `abnormal_case_update` (opt-in); API `POST /cases/{id}` | Acknowledge / action_required |
| `idp.signin_logs` | R | `abnormal_employee_logins_list`; API `GET /employee/{email}/logins` | 30 days, CSV |
| `idp.get_user` / `user.lookup` | R | `abnormal_employee_get`, `abnormal_employee_identity_get`; API `/employee/{email}`, `/employee/{email}/identity` | Genome behavioural profile |
| `idp.audit_logs` | R | `abnormal_audit_logs_list`; API `GET /auditlogs` | Abnormal portal audit (not the IdP) |
| `ti.reports` | R | `abnormal_mailbox_campaigns_list`, `abnormal_vendor_cases_list`; API `/abusecampaigns`, `/vendor-cases` | User-reported campaigns, vendor compromise |
| `email.purge` | D | `abnormal_threat_remediate`, `abnormal_search_remediate` (opt-in); API `POST /threats/{id}` `{"action":"remediate"}`, `POST /search/remediate` | Moves messages out of mailboxes; reversible via `unremediate` / `move_to_inbox`, but treated as D per contract |
| `email.block_sender` | C | `manual` | No documented block-list endpoint in API v1 |

## Tier C/D tools to gate or deny
| Tool | Tier | Gate |
|---|---|---|
| GregDog `abnormal_threat_remediate`, `abnormal_search_remediate` | D | Off by default (`ABNORMAL_ALLOW_RESPONSE`); also add to client deny list |
| GregDog `abnormal_case_update`, `abnormal_detection360_report_submit` | R* | Off by default; allowed with analyst confirmation |
| GregDog evidence tools | R (sensitive) | Off by default (`ABNORMAL_ALLOW_EVIDENCE_DOWNLOAD`) |
| WYRE `abnormal_remediation_manage` | D | Deny in client permissions |

## Gotchas
- Base URLs: US `https://api.abnormalplatform.com/v1`, EU `https://eu.rest.abnormalsecurity.com/v1` (both in the official
  OpenAPI spec); FedRAMP `https://rest.abnormalsecurity.us/v1` (from the GregDog server docs, `TODO-verify`).
- `GET /threats` **without** `filter` returns only the top 100 threat IDs with no paging; always pass
  `filter=receivedTime gte ... lte ...` (or `latestTimeRemediated`). `/cases` filters on `lastModifiedTime`
  (spec examples also show `createdTime`, `customerVisibleTime`).
- Pagination: `pageSize` + `pageNumber`; follow `nextPageNumber` until absent.
- Remediation actions are asynchronous: they return an `action_id`; poll `GET /threats/{id}/actions/{action_id}`.
- `Mock-Data: True` header returns official test data (useful for testing the script without touching real mail).
- Rate limits: not stated in the spec (`TODO-verify`); the script backs off on 429 with `Retry-After`.

Sources (checked 2026-12): official OpenAPI spec https://app.swaggerhub.com/apis-docs/abnormal-security/abx/1.4.3
(machine-readable: https://api.swaggerhub.com/apis/abnormal-security/abx/1.4.3), https://github.com/GregDog/mcp-server-abnormal ,
https://github.com/WYRE-AI/abnormal-mcp , https://abnormal.ai/blog/abnormal-accelerates-developer-velocity-with-mcp
