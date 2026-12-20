# Tenable Cloud Security integration pack

Status: `mcp-official` (hosted "Hexa AI via MCP Server" for Tenable Cloud Exposure; tool names not published)

## Products covered
- **Tenable Cloud Security** (formerly **Ermetic**), now sold as **Tenable Cloud Exposure** inside Tenable One:
  CSPM/CNAPP findings, CIEM (effective permissions, excessive permissions, JIT access), cloud inventory
  ("entities"), workload vulnerabilities (VPR, EPSS), Kubernetes posture, IaC.
- Overlap: Tenable Vulnerability Management, Tenable Security Center and Tenable Identity Exposure have their own
  MCP servers (Hexa AI at `https://cloud.tenable.com/mcp/`, the Security Center MCP, the Identity Exposure Exchange
  listings). They are separate products. Use a vulnerability-management pack for scanner findings; use this pack for
  cloud posture and CIEM.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Tenable Cloud Exposure, Hexa AI via MCP Server | official (hosted) | Endpoint `https://app.tenable.com/api/mcp`; docs https://docs.tenable.com/cloud-exposure/Content/console/overview/hexa-ai-via-mcp-server.htm | HTTP (MCP over HTTP) | `Authorization: Bearer <service account secret>` **or** OAuth (authorization code + PKCE, client ID metadata document; no client registration) | 2026-12 |
| Community Tenable servers (Tenable Exchange "Contributed", `pytenable-mcp` on PyPI) | community | https://exchange.tenable.com/mcp-servers | stdio | API keys | 2026-12 (target Tenable VM, not Cloud Security) |

**Tool names are not listed in the Tenable docs.** The page describes capabilities only: search cloud assets,
investigate findings, review IAM permissions, query compliance posture. After connecting, run `/mcp` (Claude Code)
or `tools/list` and fill `capabilities.yaml`. Until then every mapping is `TODO-verify`.

## Setup

### Claude Code (command from the Tenable docs)
```bash
claude mcp add --transport http tenable-cloud-security https://app.tenable.com/api/mcp \
  --header "Authorization: Bearer ${TENABLE_CS_SERVICE_ACCOUNT_SECRET}"
# or OAuth: omit --header, then /mcp and sign in in the browser (acts with your user permissions)
```
Project `.mcp.json`: see `mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "tenable-cloud-security": {
      "type": "remote",
      "url": "https://app.tenable.com/api/mcp",
      "headers": { "Authorization": "Bearer {env:TENABLE_CS_SERVICE_ACCOUNT_SECRET}" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.tenable-cloud-security]
url = "https://app.tenable.com/api/mcp"
bearer_token_env_var = "TENABLE_CS_SERVICE_ACCOUNT_SECRET"   # key name per Codex version: TODO-verify
```

## Least privilege
- **Read (R/E):** a Cloud Exposure **service account** (Settings > Access Management) with a **read-only role
  scoped** to the accounts / folders the SOC covers. OAuth users get their own permissions.
- **Response (C):** Tenable Cloud Security can apply remediation and approve JIT access requests in some
  configurations; keep any write-capable role on a **separate** service account that the agent does not hold by
  default. Containment itself (disable key, deny policy) is done in the cloud provider (see `aws-security`,
  `microsoft-defender-for-cloud`, `google-security-command-center`).
- Claude Desktop stores the bearer token in plain text in its config: keep it off shared drives and rotate it if
  exposed.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `cspm.findings` | R | MCP `TODO-verify`; GraphQL `Findings` | Filters `Severities`, `Statuses`, `Types`, `Providers`, `AccountIds`, `Categories` |
| `cloud.inventory` | R | MCP `TODO-verify`; GraphQL `Entities` | Accounts, resources, tags |
| `cloud.iam_policies` | R | MCP `TODO-verify` ("review IAM permissions"); console CIEM | GraphQL object `TODO-verify` |
| `vuln.findings` | R | MCP `TODO-verify`; GraphQL `VulnerabilityInstances` / `Findings` with vulnerability `Types` | VPR, EPSS |
| `k8s.inventory` | R | MCP `TODO-verify`; `Entities` filtered to Kubernetes types (`TODO-verify`) | |
| `siem.update_alert` | R* | console (finding status / ignore) | API mutation `TODO-verify` |
| `cloud.disable_key`, `cloud.quarantine_resource` | C | manual / provider pack | |

## Tier C/D actions exposed by the server
Unknown until `tools/list`. Treat any tool that remediates, approves access, changes finding status or creates
exclusions as tier C and deny it for the read service account (Claude Code: `permissions.deny:
["mcp__tenable-cloud-security__<tool>"]`).

## Gotchas
- Tenable asks integrations to **poll at most once a day** and to keep a ~12-hour cooldown on user-triggered pulls.
  Use the MCP server or the script for on-demand investigation, not for bulk sync loops.
- Pagination: cursor (`first` / `after`, `pageInfo.endCursor`), 50–100 per page for `Findings` and `Entities`.
- Partner use cases on the developer portal may return **no results until Tenable validates the integration**;
  customer service accounts should work, but confirm with a small query first.
- Data goes to the LLM provider you choose: check data-handling requirements before connecting.
