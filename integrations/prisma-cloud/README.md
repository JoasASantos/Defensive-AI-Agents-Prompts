# Palo Alto Networks Prisma Cloud / Cortex Cloud integration pack

Status label: **`api`** for Prisma Cloud (CSPM, "Enterprise Edition"); **`mcp-official`** (tools `TODO-verify`)
for tenants already migrated to **Cortex Cloud**.

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Prisma Cloud CSPM (alerts,
policies, RQL config / event / network search) and, where you run it, Cortex Cloud. The operating skill is
`skills/vendors/prisma-cloud/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Prisma Cloud CSPM (Enterprise Edition, "RedLock" API) | Alerts (config, network, audit_event, anomaly policies), policies, compliance |
| Prisma Cloud RQL (Resource Query Language) | `config from cloud.resource`, `event from cloud.audit_logs`, `network from vpc.flow_record`, `config from iam` |
| Prisma Cloud CIEM (IAM query) | Effective permissions (`config from iam where ...`) |
| Prisma Cloud Compute / CWPP (Defenders, runtime, image vulns) | Mentioned only: separate API (`/api/v<ver>/...` on the Compute console, see pan.dev/compute). `TODO-verify` per tenant |
| Cortex Cloud (Prisma Cloud successor on the Cortex platform) | Issues, cases, assets via the Cortex MCP Server or Cortex public API (`TODO-verify`) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Prisma Cloud CSPM MCP server | none-known | — | — | — | 2026-12 |
| Cortex MCP Server (Cortex Cloud / XSIAM / XDR; downloaded from the tenant) | official | https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/onboard-and-configure/post-deployment-steps/cortex-mcp-server/install-the-cortex-mcp-server | stdio (default), Streamable HTTP optional | Cortex API key + API key ID + Cortex API (PAPI) URL; env var names are in the bundled README (`TODO-verify`) | 2026-12 |
| `prisma-cloud-docs-mcp-server` (clarkemn) | community | https://github.com/clarkemn/prisma-cloud-docs-mcp-server (PyPI `prisma-cloud-docs-mcp-server`) | stdio | none (searches public docs only, **no tenant data**) | 2026-12 (3 stars, last push 2026-12, MIT) |

Notes:
- **No MCP server reads Prisma Cloud CSPM tenant data today** (checked 2026-12, GitHub/PyPI/vendor docs).
  Use `skills/vendors/prisma-cloud/scripts/prisma_cloud_api.py` or the console.
- **Cortex MCP Server**: delivered as a zip from *Settings → Configurations → Integrations → Cortex MCP Server*;
  runs in Docker (`docker run --env-file .env -it cortex-mcp`) or Poetry (`python src/cli.py start [OPTIONS]`).
  Palo Alto states the API key "has read and write capabilities": create it with the **Standard** security level
  and a least-privilege role. Tool names are not published outside the bundle: list them with `/mcp` in Claude Code
  or a `tools/list` call and map them in `capabilities.yaml` (`TODO-verify`). The CLI `update` command refreshes
  `builtin_components`; pin the version you reviewed.
- The docs server (clarkemn) exposes `index_prisma_docs`, `index_prisma_api_docs`, `search_prisma_docs`,
  `search_prisma_api_docs`, `search_all_docs`, `get_index_status` (README). Useful only to look up RQL syntax and API
  references. Community server: review the code, pin a version, run with least privilege.

## Setup

### Prisma Cloud API (script, no MCP)

Create an access key in *Settings → Access Control → Access Keys* for a dedicated service account (see least
privilege). Then:

```bash
export PRISMA_API_URL=https://api2.prismacloud.io     # your stack; see "Gotchas"
export PRISMA_ACCESS_KEY_ID=...                        # read service account
export PRISMA_SECRET_KEY=...
python3 skills/vendors/prisma-cloud/scripts/prisma_cloud_api.py alerts --since 24h --severity high critical
```

### Claude Code

Cortex Cloud (after building the image from the downloaded bundle; variables in a local `.env` that is git-ignored):

```bash
claude mcp add cortex -s project -- docker run --rm -i --env-file /secure/path/cortex-mcp.env cortex-mcp
# Optional docs-only helper (community):
claude mcp add prisma-docs -s project -- uvx prisma-cloud-docs-mcp-server@latest
```

Or copy `mcp.json` from this folder into `.mcp.json`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "cortex": {
      "type": "local",
      "command": ["docker", "run", "--rm", "-i", "--env-file", "/secure/path/cortex-mcp.env", "cortex-mcp"]
    },
    "prisma-docs": {
      "type": "local",
      "command": ["uvx", "prisma-cloud-docs-mcp-server@latest"]
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.cortex]
command = "docker"
args = ["run", "--rm", "-i", "--env-file", "/secure/path/cortex-mcp.env", "cortex-mcp"]

[mcp_servers.prisma-docs]
command = "uvx"
args = ["prisma-cloud-docs-mcp-server@latest"]
```

Keep the Cortex `.env` file outside the repository with `chmod 600`. Palo Alto recommends the `.env` file over
putting credentials in the MCP client config.

## Least privilege

Prisma Cloud permissions come from the **role** attached to the user or service account that owns the access key.

**Read key (tiers R/E):** a service account with an **Account Group Read Only** role scoped to the account groups the
SOC covers. That allows `GET /v2/alert`, `GET /alert/{id}`, `POST /search/config`, `POST /search/event`,
`POST /search` (network) and policy reads.

**Response key (R* / C):** a separate service account with **Account Group Admin** on the same account groups, used
only for `POST /alert/dismiss` (dismiss or snooze, R*), `POST /alert/reopen` (R*) and
`PATCH /alert/remediation/{id}` (CLI remediation in the cloud account: **tier C**, requires the remediation
permission on the onboarded cloud account, which itself must be read-write). `TODO-verify` the exact permission-group
names in your tenant (*Settings → Access Control → Roles / Permission Groups*).

Never give the agent **System Admin**: it can change policies, alert rules, integrations and onboarded accounts.

Cortex Cloud: create the MCP API key with the **Standard** security level and a custom role restricted to viewing
issues, cases and assets; give response permissions only to a second key on a second server entry.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `cspm.findings` | R | API `GET /v2/alert` (filters `policy.type=config`), `GET /alert/{id}` | Cortex Cloud: Cortex MCP tool `TODO-verify` |
| `siem.get_alert` | R | API `GET /alert/{id}?detailed=true` | audit_event / anomaly / network policy alerts |
| `siem.update_alert` | R* | API `POST /alert/dismiss` (with `dismissalNote`), `POST /alert/reopen` | Snooze = dismiss with `dismissalTimeRange` |
| `siem.search` | R | API `POST /search/event` (RQL `event from cloud.audit_logs ...`) | dialect: RQL (not in the contract dialect list; use `sql` as placeholder) |
| `cloud.audit_logs` | R | API `POST /search/event` | Prisma ingests CloudTrail / Azure Activity / GCP Audit; retention per licence |
| `cloud.inventory` | R | API `POST /search/config` (RQL `config from cloud.resource ...`) | Add `withResourceJson` for raw JSON |
| `cloud.iam_policies` | R | API RQL `config from iam where ...` (`TODO-verify` endpoint: IAM query API, pan.dev "Get IAM Query V2") | CIEM licence |
| `ndr.flows` | R | API `POST /search` (RQL `network from vpc.flow_record ...`) | Flow-log ingestion must be enabled |
| `k8s.inventory` | R | API `POST /search/config` (RQL over Kubernetes resources, `TODO-verify` api.name) | |
| `vuln.findings` | R | manual / Compute API (`TODO-verify`) | Host/image vulns live in Prisma Cloud Compute |
| `siem.list_rules` | R | API policies endpoints (`TODO-verify` path on pan.dev "Policy") | Read-only |
| `cloud.quarantine_resource` | C | API `PATCH /alert/remediation/{id}` (only for remediable policies) or the provider pack | Runs the policy's CLI remediation in the customer cloud |
| `cloud.disable_key` | C | provider pack (`aws-security`, ...) | Not a Prisma action |
| `cloud.delete_resource` | D | provider pack, named approver | Not a Prisma action |

## Tier C/D actions exposed (gate or deny)

- **API**: `PATCH /alert/remediation/{id}` (tier C: changes the cloud resource), `POST /alert/dismiss`,
  `POST /alert/reopen` (R*: alert state only, but dismissing hides risk: require a case reference and a note).
  The script refuses all three unless `--execute --confirm <alert-id>` is passed.
- **Cortex MCP Server**: Palo Alto states the key has read and write capabilities and recommends reviewing
  "AI-suggested actions before they run". Until the tool list is verified in your tenant, treat every non-`get`/
  non-`list`/non-`search` tool as tier C and require approval in the client permission settings.
- Deny in any agent context: policy, alert-rule, integration, account-onboarding and user/role management APIs.

## Gotchas

- **Stacks (regional API URLs)** from pan.dev: `api.prismacloud.io`, `api2`, `api3`, `api4`, `api.anz`, `api.eu`,
  `api2.eu`, `api.gov`, `api.prismacloud.cn`, `api.ca`, `api.sg`, `api.uk`, `api.ind`, `api.jp`, `api.fr`
  (all `https://...prismacloud.io` except China). Your console URL `app2.prismacloud.io` maps to `api2.prismacloud.io`.
- **Auth**: `POST /login` with `username` = access key ID, `password` = secret key → JWT `token`; send it as
  `x-redlock-auth`. Tokens time out; refresh with `GET /auth_token/extend`. The script re-logs in on 401.
- **Rate limits**: per user (all tokens of a user share the bucket), per endpoint; `GET /v2/alert` is documented at
  2 req/s, burst 10. Exceeding returns **HTTP 429** with `X-RateLimit-Remaining: 0`.
- **Pagination**: `GET /v2/alert` uses `limit` (max 10 000) + `pageToken` / `nextPageToken`; RQL searches return
  `data.nextPageToken` (follow-up page endpoints exist: "Get The Next Config/Event Search Page", `TODO-verify` paths).
- **Time ranges** in RQL APIs are body objects (`timeRange.type=relative`, `value.unit`, `value.amount`), not
  inside the RQL string.
- **Product transition**: Palo Alto is moving Prisma Cloud customers to **Cortex Cloud**; check which console
  you are on. Cortex Cloud uses the Cortex public API and MCP server, not the `x-redlock-auth` API.
- Alerts reflect the last scan of the onboarded account; ingestion cadence differs per cloud and resource type,
  so verify fixes in the provider API before closing.
