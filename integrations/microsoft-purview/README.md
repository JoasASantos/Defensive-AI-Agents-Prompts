# Microsoft Purview: integration pack

Status: `api` (Microsoft Graph security API + Office 365 Management Activity API). Official MCP servers exist
but only partly cover these use cases (see below).

## Products covered
- **Purview DLP** alerts (via Graph `security/alerts_v2`) and DLP events (Management Activity API `DLP.All`).
- **Insider Risk Management** alerts (via Graph `security/alerts_v2`; cases and user activity remain in the portal).
- **Purview Audit** (unified audit log): Graph Audit Log Query API (`/security/auditLog/queries`) and the
  Management Activity API feed.
- **eDiscovery (Premium/Standard)**: Graph `security/cases/ediscoveryCases` (cases, searches, purge).

## MCP servers

| Name | Type | URL | Transport | Auth | Covers | Checked |
|---|---|---|---|---|---|---|
| Microsoft MCP Server for IT Admins (Graph-backed) | official (Microsoft) | https://github.com/microsoft/EnterpriseMCP | remote HTTP `https://mcp.svc.cloud.microsoft/admin` | delegated Entra OAuth | Generic Graph calls (`microsoft_graph_get`, `microsoft_graph_post`, ...). Whether it permits `/security/*` audit, alert and eDiscovery paths is `TODO-verify` | 2026-12 |
| Purview DLM Diagnostics MCP (`@microsoft/purview-dlm-mcp`) | official (Microsoft) | https://github.com/microsoft/purview-dlm-mcp | stdio (`npx -y @microsoft/purview-dlm-mcp`) | interactive MSAL sign-in; env `DLM_UPN`, `DLM_ORGANIZATION` | Data Lifecycle Management troubleshooting through Exchange Online PowerShell on a read-only cmdlet allowlist. Tools: `run_powershell`, `get_execution_log`, `ask_learn`, `create_issue`, `submit_feedback`. Whether `Get-DlpCompliancePolicy` is allowlisted is `TODO-verify` | 2026-12 |
| `purview-mcp-server` (PyPI) | community | https://pypi.org/project/purview-mcp-server/ | stdio / HTTP | Azure | Purview **data governance** (Data Map/catalog), not DLP/IRM/audit: not mapped | 2026-12 |

No MCP server known (2026-12) exposes Purview DLP incidents, Insider Risk cases or the audit search as
dedicated tools. The mapping below uses the Graph API and the script; with the IT Admins server you can try the
same Graph paths through `microsoft_graph_get`.

## Setup

App registration (Entra) for the script, two apps recommended:

### Claude Code
```bash
claude mcp add --transport http entra https://mcp.svc.cloud.microsoft/admin          # generic Graph, delegated
claude mcp add purview-dlm --env DLM_UPN=${DLM_UPN} --env DLM_ORGANIZATION=${DLM_ORGANIZATION} -- npx -y @microsoft/purview-dlm-mcp
```
### OpenCode (`opencode.json`)
```json
{ "mcp": { "purview-dlm": { "type": "local", "command": ["npx", "-y", "@microsoft/purview-dlm-mcp"],
           "environment": { "DLM_UPN": "{env:DLM_UPN}", "DLM_ORGANIZATION": "{env:DLM_ORGANIZATION}" } } } }
```
### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.purview-dlm]
command = "npx"
args = ["-y", "@microsoft/purview-dlm-mcp"]
env = { DLM_UPN = "analyst@contoso.com", DLM_ORGANIZATION = "contoso.onmicrosoft.com" }
```

## Least privilege

| Profile | Permissions | Purview role group | Used for |
|---|---|---|---|
| **Read (R/E)** | Graph `SecurityAlert.Read.All`, `AuditLogsQuery.Read.All` (or per-workload `AuditLogsQuery-Exchange.Read.All`, `-SharePoint`, `-OneDrive`, `-Entra`...), `eDiscovery.Read.All`; Office 365 Management API `ActivityFeed.Read` (+ `ActivityFeed.ReadDlp` for DLP sensitive data, `TODO-verify` name) | Security Reader; Audit Reader (View-Only Audit Logs); eDiscovery Manager (view) | Investigation, dashboards |
| **Triage (R\*)** | `SecurityAlert.ReadWrite.All` | Security Operator | `dlp.update_incident` (status, classification, comments) |
| **Response (D)** | `eDiscovery.ReadWrite.All` + **Search And Purge** role (Organization Management) | Organization Management | `email.purge` only, with named approver |

Insider Risk data is sensitive (HR, legal): restrict the read app to the Insider Risk investigators and keep
pseudonymization on (Purview default) unless authorized.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `dlp.incidents` | R | API `GET /security/alerts_v2?$filter=serviceSource eq 'dataLossPrevention'` (enum confirmed in Graph v1.0 security enums, 2026-12); Management Activity `DLP.All` for matched events | |
| `dlp.update_incident` | R* | API `PATCH /security/alerts_v2/{id}`, `POST /security/alerts_v2/{id}/comments` | status, classification, determination |
| `dlp.policies` | R | manual: `Get-DlpCompliancePolicy`, `Get-DlpComplianceRule` (Security & Compliance PowerShell); `purview-dlm-mcp` `run_powershell` if allowlisted (`TODO-verify`) | no Graph API for DLP policies |
| `cloud.audit_logs` | R | API `POST /security/auditLog/queries` → poll → `GET .../records` | asynchronous |
| `siem.search` | R | same audit query API (keyword, operation, user, IP filters) | not a SIEM: no aggregation |
| `email.search` | R | API audit query (`MailItemsAccessed`, `Send`, `New-InboxRule`) or eDiscovery search | content search through eDiscovery is tier R but creates objects |
| `email.mailbox_rules` | R | audit operations `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` | |
| `case.search` / `case.get` | R | API `GET /security/cases/ediscoveryCases`, `/security/incidents` | |
| `email.purge` | **D** | API `POST /security/cases/ediscoveryCases/{caseId}/searches/{searchId}/purgeData` | max 100 items per location; permanent for Teams |
| (insider risk) | R | API `alerts_v2`: no Insider Risk value exists in the v1.0/beta `serviceSource` enum (2026-12); filter client-side on `productName` (`TODO-verify` exact string, and whether IRM alerts reach Graph in your tenant); cases: manual (portal) | |

## Tier C/D tools exposed by MCP servers
- IT Admins server: `microsoft_graph_post`, `microsoft_graph_patch`, `microsoft_graph_put`, `microsoft_graph_delete`
  could reach `purgeData` or alert updates if allowed: **deny `microsoft_graph_delete` and gate `post`/`patch`**.
- `purview-dlm-mcp`: `run_powershell` is limited by the server to read-only cmdlets; `create_issue` and
  `submit_feedback` send data to GitHub/Microsoft: deny them in SOC contexts to avoid leaking tenant details.

## Gotchas
- **Audit query API** is asynchronous and subject to tenant daily submission and concurrency limits; global
  cloud only (not GCC High/DoD/21Vianet at check time). Unified audit logging must be on.
- **Retention:** Audit Standard 180 days; Audit Premium 1 year (10 with add-on) (`TODO-verify` current values).
- **Management Activity API:** subscriptions take up to 12 h to produce first content; `startTime`/`endTime`
  ≤ 24 h apart and ≤ 7 days back; pagination via `NextPageUri` header; baseline 2,000 requests/min per tenant;
  pass `PublisherIdentifier` (your tenant GUID) to get your own quota.
- **Clouds:** Management API hosts `manage.office.com` (Enterprise), `manage-gcc.office.com` (GCC),
  `manage.office365.us` (GCC High), `manage.protection.apps.mil` (DoD).
- Insider Risk alerts in Graph carry pseudonymized users when pseudonymization is on.
- Purge is irreversible for `permanentlyDelete` and for Teams messages: tier D always.
