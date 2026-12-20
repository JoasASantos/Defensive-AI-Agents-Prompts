# Orca Security integration pack

Status label: **`mcp-official`**

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to the Orca Cloud Security Platform
(agentless CNAPP: alerts, assets, attack paths, vulnerabilities, CIEM, cloud detection and response). The operating
skill is `skills/vendors/orca-security/SKILL.md`.

## Products covered

| Product area | What the agent uses it for |
|---|---|
| Alerts (posture, vulnerability, malware, lateral movement, IAM, data, CDR) | Triage, attack-path context, status changes |
| Assets / inventory (Discovery, Orca query language "Sonar") | Resource lookup, exposure, effective AWS permissions on an asset |
| Attack paths | Blast radius to crown jewels |
| Vulnerabilities (agentless side scanning) | CVE exposure per asset |
| Cloud Detection and Response (CDR) | Cloud audit-event search (tool names `TODO-verify`) |
| Code-to-cloud (SCM posture, Terraform origin) | Who owns / which IaC created a resource |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Orca MCP Server (hosted, central) | official | https://mcp-docs.orca.security/ ; endpoint `https://mcp.orcasecurity.io` | HTTP (remote) | OAuth 2.0 (browser approval). The central endpoint **does not support token auth** | 2026-12 |
| Orca MCP Server (hosted, regional, token) | official | `https://api.orcasecurity.io/mcp` (US), `https://api.eu.orcasecurity.io/mcp`, `https://api.au.orcasecurity.io/mcp`, `https://api.in.orcasecurity.io/mcp`, `https://api.sa.orcasecurity.io/mcp` | HTTP (remote) | Header `Authorization: Token <ORCA_API_TOKEN>` | 2026-12 |
| `orca-mcp-server` (local, PyPI) | official (older) | https://pypi.org/project/orca-mcp-server/ (v1.0.2, 2025-05; linked repo github.com/orcasecurity/orca-mcp-server now returns 404) | stdio via `uvx` | `ORCA_AUTH_TOKEN`, `ORCA_API_HOST` (default `https://api.orcasecurity.io`), `ORCA_REQUEST_TIMEOUT` | 2026-12 |

Notes:
- Prefer the **hosted** server: it is what Orca documents today and what its own plugins
  (e.g. https://github.com/orcasecurity/antigravity-plugin) connect to. The PyPI package is from 2025 and its
  repository is no longer public; use it only if you cannot reach the hosted endpoint, and pin the version.
- Every action runs with **the Orca user's (or token's) own permissions**.
- Discovery queries through MCP **consume Orca AI credits**.
- Tool names below are copied from the Orca MCP docs, which present them as examples, not a complete list. The
  hosted server also offers alert status/score changes, snooze, comments, crown-jewel marking, Orca AI agent runs and
  CDR event search (per the Orca plugin README); those tool names are `TODO-verify`: list them with `/mcp` in
  Claude Code or a `tools/list` call.

## Setup

### Claude Code

```bash
# Interactive (OAuth): then run /mcp, select the Orca server, Authenticate
claude mcp add --transport http orca https://mcp.orcasecurity.io

# Automation (token, regional endpoint)
claude mcp add --transport http orca https://api.orcasecurity.io/mcp \
  --header "Authorization: Token ${ORCA_API_TOKEN}"
```

Or copy `mcp.json` from this folder into `.mcp.json` (token variant). Tools appear as `mcp__orca__<tool>`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "orca": {
      "type": "remote",
      "url": "https://api.orcasecurity.io/mcp",
      "headers": { "Authorization": "Token {env:ORCA_API_TOKEN}" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.orca]
url = "https://api.orcasecurity.io/mcp"
http_headers = { "Authorization" = "Token ${ORCA_API_TOKEN}" }   # TODO-verify: header/env interpolation support in your Codex version
```

If your Codex version supports only stdio servers, bridge with a reviewed `mcp-remote`-style proxy or use the
legacy `uvx orca-mcp-server` with `ORCA_AUTH_TOKEN` forwarded via `env_vars = ["ORCA_AUTH_TOKEN", "ORCA_API_HOST"]`.

## Least privilege

- **Read token / user (tiers R/E):** an Orca role at **Viewer/Auditor** level (`TODO-verify` exact built-in role names
  in *Settings → Users & Permissions*), scoped to the business units the SOC covers. Integration docs report that a
  token whose role is below Auditor gets HTTP 403 on alerts.
- **Response token (R\*):** a second token whose role can change alert status, snooze and comment, used by a second
  MCP server entry (`orca-response`) that the client gates by approval.
- Orca is agentless and read-mostly: it does not isolate hosts or change cloud resources. Containment goes through
  the provider or EDR pack.
- Tokens live in environment variables or a secret manager; never in `.mcp.json` literals.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `cspm.findings` | R | `get_alert`, `discovery_search` | `discovery_search` returns ≤10 results + `app_url` |
| `siem.get_alert` | R | `get_alert`, `get_alert_attack_path_data` | CDR alerts too |
| `siem.update_alert` | R* | `update_alert_status` (`open`, `in_progress`, `resolved`) | Snooze/comment tools `TODO-verify` |
| `cloud.inventory` | R | `get_asset_by_id`, `get_asset_by_name`, `get_asset_by_alert_id`, `discovery_search` | |
| `cloud.iam_policies` | R | `get_aws_effective_permissions_policy_on_asset` | AWS only |
| `k8s.inventory` | R | `discovery_search` | Natural-language over K8s assets |
| `vuln.findings` | R | `discovery_search`, `get_alert` (vulnerability alerts) | CVE catalog tool `TODO-verify` |
| `edr.file_prevalence` | R | `get_assets_with_similar_malware`, `get_alerts_with_similar_malware` | Agentless malware scan results by SHA-256 |
| `cloud.audit_logs` | R | CDR event search tool `TODO-verify` | Otherwise provider pack |
| `asset.lookup` | R | `get_code_origin`, `get_terraform_chain`, `get_scm_posture_alerts_on_asset` | Owner via code origin |
| `ti.reports` / docs | R | `documentation_search` | Orca product docs only |
| `cloud.disable_key`, `cloud.quarantine_resource`, `cloud.delete_resource` | C / D | not in Orca → provider pack | |

## Tier C/D actions the server exposes (gate or deny)

Orca exposes **no tier C/D cloud actions** (agentless platform). State-changing tools are alert-level (R\*):
- `update_alert_status` (confirmed).
- Alert score change, snooze, comment, crown-jewel marking, running Orca AI agents (`TODO-verify` names).
Gate them in the read server's client permissions (deny) and allow only on the response entry with approval.
Snoozing or resolving an alert hides risk: require a case reference.

## Gotchas

- **Regions:** OAuth works only on the central `mcp.orcasecurity.io`; token auth only on the regional `api.<region>`
  endpoints (US has no region prefix). A token from one region fails in another.
- **AI credits:** `discovery_search` consumes Orca AI credits; prefer `get_*` tools when you have an ID.
- **Result cap:** `discovery_search` returns at most 10 results; use the `app_url` or narrow the phrase.
- **Rate limits:** not published by Orca (`TODO-verify`); back off on HTTP 429.
- **Scan cadence:** agentless side-scanning runs periodically, so a fixed issue stays open until the next scan;
  verify in the provider API first.
- **REST API docs are behind the Orca login** (`docs.orcasecurity.io` redirects to region selection), so this pack
  does not ship an API script; see `skills/vendors/orca-security/references/api.md`.
