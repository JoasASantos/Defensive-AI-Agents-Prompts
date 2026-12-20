# Wiz integration pack

Status: `mcp-official` (remote, hosted by Wiz; preview / tenant feature flag)

## Products covered
- **Wiz Cloud (CNAPP)**: Issues (cloud configuration, toxic combinations), Security Graph and inventory,
  vulnerability findings, CIEM / effective permissions.
- **Wiz Defend**: runtime and cloud threat detections (Issues of type `THREAT_DETECTION`, detections and cloud events).
- **Wiz Code** is out of scope for this pack (see `vulnerability-prioritization` for code findings).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Wiz MCP Server (remote) | official | Endpoint `https://mcp.app.wiz.io` ([launch blog](https://www.wiz.io/blog/introducing-mcp-server-for-wiz); setup docs behind login: `https://docs.wiz.io/docs/set-up-wiz-mcp-server`, `https://docs.wiz.io/docs/connect-remote-wiz-mcp-server`) | streamable HTTP (`TODO-verify` in the Wiz docs) | OAuth 2.0 with PKCE and Dynamic Client Registration (user sign-in), or a "Wiz MCP Integration" service account (client ID + secret + tenant data center) | 2026-12 |
| Third-party aggregators (Composio, StackOne, Merge) | community / commercial | not listed: they proxy the Wiz API through their own platform | - | vendor account | 2026-12 |

Sources used to confirm the endpoint and auth: Wiz blog (2025-04-21), the AWS DevOps Agent Wiz connector page
(`https://aws.github.io/tools-for-devops-agent/connectors/wiz/`), Aembit's Wiz guide
(`https://docs.aembit.io/user-guide/deploy-install/mcp-identity-gateway/supported-servers/wiz`, endpoint
`https://mcp.app.wiz.io`, admin scope `read:all offline_access`) and Speakeasy's Wiz guide.

**Tool names are not public.** Wiz's own tool list sits behind the customer docs login. The only tool name seen in a
public source is `devops_resource_auditing_skill` (toolset `devops`, read-only, per the AWS DevOps Agent page).
Every other mapping in `capabilities.yaml` is `TODO-verify`. After connecting, list tools with `/mcp` in Claude Code,
or send `tools/list`, and fill the mapping in. Wiz says tools are added over time, so re-check permissions when new
tools appear.

The server must be enabled by a Wiz admin: **Settings > Tenant > AI Features**
(`https://app.wiz.io/settings/ai-features`). Service-account mode uses an integration created at
`https://app.wiz.io/settings/deployments/integrations/new/wiz-mcp` (scope it to Projects).

## Setup

### Claude Code
```bash
# OAuth sign-in (acts as you, with your Wiz role and Projects)
claude mcp add --transport http wiz https://mcp.app.wiz.io
# then run /mcp in Claude Code and complete the browser sign-in
```
Service-account mode: the header format for client credentials on the remote endpoint is `TODO-verify` in the Wiz
docs. Prefer OAuth until confirmed.

Project `.mcp.json`: see `mcp.json` in this folder.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "wiz": { "type": "remote", "url": "https://mcp.app.wiz.io", "enabled": true }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.wiz]
url = "https://mcp.app.wiz.io"
# Codex remote MCP + OAuth: run `codex mcp login wiz` if your Codex version supports it (TODO-verify per version)
```

## Least privilege
- **Read (tiers R/E):** a Wiz service account or user role limited to read on the Projects the SOC needs.
  For the GraphQL API (`scripts/wiz_api.py`) the service account scopes are typically `read:issues`,
  `read:vulnerabilities`, `read:resources` (inventory / graph), `read:cloud_events` / `read:detections` for Wiz Defend
  (scope names `TODO-verify` in the Wiz service-account UI). The MCP admin OAuth flow requests `read:all offline_access`.
- **Response (tier C):** a separate service account with `update:issues` (status, notes, ignore rules) and, if used,
  automation-rule / integration permissions. Keep it out of the agent's default environment.
- Wiz does not isolate hosts or disable cloud keys itself. Containment is done in the cloud provider, EDR or IdP
  (see `aws-security`, `microsoft-defender-for-cloud`, `google-security-command-center` and EDR packs).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `cspm.findings` | R | MCP `TODO-verify`; API `issuesV2` (types `CLOUD_CONFIGURATION`, `TOXIC_COMBINATION`) | Issue = control match on a resource, with project and severity |
| `cloud.inventory` | R | MCP `TODO-verify`; API Security Graph search (`graphSearch`, `TODO-verify`) | Graph query returns resources + relationships (exposure, identities, data) |
| `cloud.iam_policies` | R | MCP `TODO-verify`; Security Graph query on identities and effective permissions | CIEM: "who can access this bucket" |
| `vuln.findings` | R | MCP `TODO-verify`; API `vulnerabilityFindings` | Includes `hasExploit`, `hasCisaKevExploit` |
| `k8s.inventory` | R | MCP `TODO-verify`; Security Graph (Kubernetes cluster / workload types) | |
| `cloud.audit_logs` | R | Wiz Defend cloud events (`TODO-verify`); otherwise the provider pack | Wiz ingests CloudTrail / Activity / Audit logs; the raw source is authoritative |
| `siem.get_alert` / `edr.get_alert` | R | `issuesV2` filtered on `type: THREAT_DETECTION` | Wiz Defend threats and Wiz Sensor runtime detections |
| `siem.update_alert` | R* | API `updateIssue` mutation (`TODO-verify`) / console | Status, note, resolution reason |
| `cloud.disable_key`, `cloud.quarantine_resource`, `cloud.delete_resource` | C/D | manual (cloud provider) | Wiz shows the remediation; execute in the provider with approval |

## Tier C/D actions exposed by the server
Unknown until tool names are listed. Wiz describes MCP capability groups "Discovery, Analysis, Remediation":
treat any tool whose name contains `update`, `create`, `resolve`, `ignore`, `remediat`, `run` or `trigger` as tier C
and gate it with `preapproved_actions` or block it in the client permission settings (for Claude Code:
`permissions.deny: ["mcp__wiz__<tool>"]`). The `devops` toolset is documented as read-only.

## Gotchas
- **Data center:** API URL is per tenant data center, `https://api.<dc>.app.wiz.io/graphql` (e.g. `us17`, `eu1`);
  find it in **Tenant Info > Data Centers and Regions**. Auth URL: `https://auth.app.wiz.io/oauth/token`
  (older tenants may use a Cognito URL; `TODO-verify` for yours).
- **Rate limits:** per service account, per second; 429 needs short backoff (the script retries).
- **Project scoping:** a Project-scoped account silently returns fewer results. Say so in `gaps`.
- **Graph query size:** large Security Graph queries time out; paginate with `first`/`after` (≤ 500 per page).
- **Refresh tokens** from OAuth expire after about a month; users must reconnect.
- **Preview feature:** tool names and behaviour can change. Pin expectations by re-running `tools/list` after upgrades.
