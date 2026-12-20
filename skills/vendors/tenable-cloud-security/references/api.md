# Tenable Cloud Security API reference (GraphQL)

Checked: 2026-12. Sources:
- Tenable developer portal, "Tenable Cloud Exposure" integrations page:
  https://developer.tenable.com/docs/cloud-security-integrations (public)
- The in-product API reference (`https://docs.app.tenable.com/docs/api`) redirects to the login page, so the full
  schema could not be read. pyTenable has a `CloudSecurity` GraphQL client (env `TCS_URL`, `TCS_API_KEY`):
  https://pytenable.readthedocs.io/en/latest/api/cloudsecurity/index.html

## Auth
- Create a **service account** in Tenable Cloud Exposure (**Settings > Access Management**) with a read-only role
  scoped to the accounts you need; copy its secret.
- Send it as `Authorization: Bearer <secret>`: confirmed for the MCP endpoint; **`TODO-verify`** for the GraphQL
  API (pyTenable takes a single `api_key`, which fits a bearer token).
- Send a descriptive `User-Agent` (Tenable asks integrations to).

## Base URL
- Single GraphQL endpoint ending in `/graphql` (developer portal). The full host for your tenant is **`TODO-verify`**:
  read it in the in-product API docs and set `TENABLE_CS_API_URL`. (Legacy Ermetic tenants used
  `https://<tenant>.app.ermetic.com/...`: `TODO-verify` whether still valid.)
- MCP endpoint (separate, confirmed): `https://app.tenable.com/api/mcp`.

## Read operations (from the developer portal examples)
| Use case | Root field | Filter keys (inside `filter`) | Page size |
|---|---|---|---|
| Posture findings | `Findings` | `AccountIds`, `Categories`, `Families`, `Providers`, `Severities`, `Statuses`, `SubStatuses`, `Types` | ≤ 100 |
| Vulnerability findings only | `Findings` with `Types` = vulnerability types | as above | ≤ 100 |
| Inventory | `Entities` | `AccountIds`, `Providers` | ≤ 100 |
| Vulnerabilities | `Vulnerabilities` (portal example: CVSS, VPR, EPSS, sources) | `VprSeverities` | ≤ 10,000 |
| VM vulnerabilities | `VulnerabilityInstances` | `VprSeverities`, `Resolved` | ≤ 10,000 |
Confirmed `Findings` node fields: `AccountId`, `AccountName`, `AccountPath`, `Context`, `CreationTime`,
`Description`, `Id`, `Link`, `OpenTime`, `Policy`, `Provider`, `Remediation`, `Resources`, `Severity`, `Status`,
`SubStatus`, `StatusUpdateTime`. `Entities` fields: `AccountId`, `AccountName`, `CreationTime`, `Id`, `Labels`,
`Name`, `Provider`, `Region`, `SyncTime`, `Tags`, with inline fragments such as `AwsResource`, `ContainerImage`,
`VirtualMachine`. Enum spellings (for example `Critical` vs `CRITICAL`) and the filter input type names are
`TODO-verify`.

```bash
curl -s -X POST "${TENABLE_CS_API_URL}" \
  -H "Authorization: Bearer ${TENABLE_CS_API_TOKEN}" -H 'Content-Type: application/json' \
  -H 'User-Agent: defensive-ai-agents/1.0' \
  -d '{"query":"{ Findings(first: 50, after: null, filter: {Severities: [High]}) { nodes { Id Severity Status Policy AccountName Resources CreationTime } pageInfo { hasNextPage endCursor } } }"}'
```

## Response operations
No response endpoints are documented publicly. Finding status changes, exclusions, JIT approvals and
auto-remediation are `TODO-verify` (console). Treat them as tier C and do containment in the cloud provider.
The script implements none.

## Pagination
Cursor-based: `first` + `after` (start `null`), loop while `pageInfo.hasNextPage`, pass `pageInfo.endCursor`.
Page size 50–100 for `Findings` / `Entities`.

## Rate limits
No numbers published. Tenable "may enforce rate limits or usage quotas" and asks for at most one automated poll
per day and ~12 h cooldown on user-triggered pulls. The script backs off on 429/5xx.

## Script
`scripts/tenable_cloud_security_api.py`: read-only (`mutation` refused). Subcommands `findings`, `entities`,
`vulns`, `raw`. If a typed query fails on your schema, copy a working query from the in-product API explorer and
use `raw`.
