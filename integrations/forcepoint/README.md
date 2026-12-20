# Forcepoint (DLP / Data Security Cloud SSE) integration pack

Status label: **`api`** (a community MCP server exists, `mcp-community`, but it requires Postgres + Vault and exposes
high-risk policy-write tools; the recommended read path is the REST API through
`skills/vendors/forcepoint/scripts/forcepoint_api.py`).

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Forcepoint data-protection
products. The operating skill is `skills/vendors/forcepoint/SKILL.md`.

## Products covered

| Product | What the agent uses it for | API |
|---|---|---|
| Forcepoint DLP (on-prem Security Manager, v8.9+ / 9.x / 10.x) | DLP and Discovery incidents (channel, policy, action, severity, source, destination), incident status/assignment/comments, policy and rule inventory | DLP REST API `/dlp/rest/v1/...` on the DLP Manager |
| Forcepoint ONE SSE / Data Security Cloud SSE (CASB, SWG, ZTNA; ex-Bitglass) | Cloud audit, access, admin, SWG web and SWG web-DLP logs | Legacy Log Export REST API (`portal.bitglass.com`), being replaced by Forcepoint Insights export |
| Forcepoint Insights | Unified export of SSE and Data Security Cloud DLP data (`SSE/*`, `DS/DLPIncidents`) | Insights Export API `POST /api/export/{PPCODE}/{COLLECTION}` with an API-key token (https://help.forcepoint.com/insights/en-us/userguide/guid-8c9547fd-851d-429c-a8b1-672de556b239.html) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `forcepoint-mcp` (LesterAJohn) | community | https://github.com/LesterAJohn/forcepointDLP-mcp | stdio (`npm run start:stdio`) or streamable HTTP (`http://127.0.0.1:3000/mcp`) | Forcepoint DLP application admin credentials stored in **Vault**, config in **Postgres**; optional `MCP_ADMIN_AUTH_KEY` for mutating tools | 2026-12 (0 stars, last push 2026-08, MIT; Glama lists it as inactive) |
| Official Forcepoint MCP server | none-known | — | — | — | 2026-12 |

`forcepoint-mcp` tools (copied from its README; DLP 9.0 REST surface):

| Tool | State change |
|---|---|
| `forcepoint_get_incidents` | no |
| `forcepoint_list_enabled_policies`, `forcepoint_get_policy_rules`, `forcepoint_get_rule_severity_action`, `forcepoint_get_source_destination`, `forcepoint_list_rule_exceptions`, `forcepoint_get_rule_exception_details` | no |
| `forcepoint_schema_discovery`, `forcepoint_query_suggestion`, `forcepoint_connection_info`, `forcepoint_scope_info`, `forcepoint_health_check`, `forcepoint_get_user_connection`, `forcepoint_get_user_auth_state`, `forcepoint_list_mcp_user_tokens` | no (server housekeeping) |
| `forcepoint_update_incidents` | **yes** (status, severity, assignee, tag, comment, **RELEASE**, false-positive) |
| `forcepoint_post_policy_rules`, `forcepoint_post_rule_severity_action`, `forcepoint_post_source_destination`, `forcepoint_post_rule_exceptions` | **yes, high risk** (changes DLP enforcement) |
| `forcepoint_set_user_connection`, `forcepoint_set_user_password`, `forcepoint_update_user_tokens`, `forcepoint_issue_refresh_token`, `forcepoint_issue_access_token`, `forcepoint_create_mcp_user_token`, `forcepoint_revoke_mcp_user_token` | **yes** (credential and token management; `forcepoint_create_mcp_user_token` returns a raw bearer token) |
| `forcepoint_api_request` | depends on method: treat as **write** |

**Community warning:** review the code, pin a commit, run with least privilege, keep it on localhost, and set
`MCP_ADMIN_AUTH_KEY` so mutating tools need a key the agent does not hold.

## Setup

Create an **Application** administrator in the Forcepoint Security Manager (**Settings → General → Administrators**,
account type *Application*; network accounts cannot be used). Give it the narrowest DLP role (see below).

```bash
export FP_DLP_URL=https://dlp-manager.example.local:9443   # DLP Manager host:port (TODO-verify your port)
export FP_DLP_USERNAME=...                                   # application admin (read role)
export FP_DLP_PASSWORD=...
export FP_DLP_CA_BUNDLE=/path/to/manager-ca.pem              # optional: trust the Manager's certificate
```

### Running the community server (optional)

```bash
git clone https://github.com/LesterAJohn/forcepointDLP-mcp && cd forcepointDLP-mcp
git checkout <reviewed-commit>
cp .env.example .env    # set FORCEPOINT_BASE_URL, POSTGRES_*, VAULT_*, MCP_ADMIN_AUTH_KEY
docker compose up -d postgres vault && npm install
```

### Claude Code

```bash
claude mcp add forcepoint -s project -- npm --prefix /opt/forcepointDLP-mcp run start:stdio
```
or `mcp.json` from this folder. Tools appear as `mcp__forcepoint__forcepoint_*`. Deny write tools in
`.claude/settings.json` permissions (`"deny": ["mcp__forcepoint__forcepoint_post_*", "mcp__forcepoint__forcepoint_update_incidents", ...]`).

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "forcepoint": {
      "type": "local",
      "command": ["npm", "--prefix", "/opt/forcepointDLP-mcp", "run", "start:stdio"],
      "environment": { "MCP_ADMIN_AUTH_KEY": "{env:FP_MCP_ADMIN_AUTH_KEY}" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.forcepoint]
command = "npm"
args = ["--prefix", "/opt/forcepointDLP-mcp", "run", "start:stdio"]
env_vars = ["FP_MCP_ADMIN_AUTH_KEY"]
```
(The server reads its Forcepoint credentials from Vault/Postgres, not from the client config.)

## Least privilege

**Read (tiers R/E):** an Application administrator with a DLP role limited to **viewing incidents and policies**
(Incident Management view, Policy Management view). Exact role/permission names in the Security Manager:
`TODO-verify` (role model differs by version). Restrict which incident data the role sees (forensics viewing
is sensitive: prefer roles that cannot view forensics / matched content).

**Response / workflow (R*, C):** a separate Application administrator allowed to **update incidents** (status,
assignment, comments). Keep **Release** and **policy editing** out of agent credentials entirely.

**SSE logs:** an OAuth token from **Settings → API Interface → OAuth** with only the "Access your Forcepoint logs
(logs api)" permission. The legacy page also documents HTTP Basic with a sysadmin account: avoid it for agents.
**Insights:** an API key used only for export.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `dlp.incidents` | R | `forcepoint_get_incidents`; API `POST /dlp/rest/v1/incidents` | `type` INCIDENTS or DISCOVERY; `from_date`/`to_date` `dd/MM/yyyy HH:mm:ss`; filters below |
| `dlp.policies` | R | `forcepoint_list_enabled_policies`, `forcepoint_get_policy_rules`, `forcepoint_get_rule_severity_action`, `forcepoint_get_source_destination`, `forcepoint_list_rule_exceptions`; API `GET /dlp/rest/v1/policy/...` | Rules, classifiers, severity/action, sources/destinations, exceptions |
| `dlp.update_incident` | R* | `forcepoint_update_incidents` (STATUS, SEVERITY, ASSIGN_TO, ADD_COMMENT, TAG, FALSE_POSITIVE only); API `POST /dlp/rest/v1/incidents/update` | **RELEASE is excluded**: it releases quarantined/blocked data |
| `proxy.logs` | R | API (SSE log export, `type=swgweb`) | Legacy, 300 requests/day per log type |
| `cloud.audit_logs` | R | API (SSE log export, `type=cloudaudit` / `admin`) | SaaS activity seen by CASB |
| `dlp.incidents` (SSE) | R | API (SSE log export, `type=swgwebdlp`) | Web DLP matches from SWG |
| DLP policy changes | C | manual | No contract capability; policy POSTs are change-managed, never agent-driven |

## Tier C/D actions exposed by the MCP server (gate or deny)

Deny: `forcepoint_post_policy_rules`, `forcepoint_post_rule_severity_action`, `forcepoint_post_source_destination`,
`forcepoint_post_rule_exceptions` (enforcement changes, hard to roll back), `forcepoint_api_request` (generic),
token/credential tools. Gate: `forcepoint_update_incidents` (allowed for status/comment/assign; **deny RELEASE**,
which lets blocked data leave).

## Gotchas

- **Two-step JWT auth:** `refresh-token` (username/password headers) then `access-token` (header
  `refresh-token: Bearer <refresh>`). Using the refresh token on incident APIs returns 403.
- **10,000 incidents per response**, no documented cursor: split the time range (the script halves windows that
  return 10,000). Max 1,000 IDs per `ids` / `event_ids` / `incident_keys` list.
- **Date format** is `dd/MM/yyyy HH:mm:ss` in the **Manager's time zone** (`TODO-verify` whether UTC); state the
  zone in evidence.
- **420** status means "no incidents found" (not an error).
- `partition_index` speeds up updates; without it the Manager scans partitions (`scan_partitions` ALL / LAST_ACTIVE).
- Self-signed Manager certificates are common; use `FP_DLP_CA_BUNDLE` rather than disabling verification.
- SSE legacy log API: 300 requests per day **per log type**, resets 00:00 UTC; `nextpagetoken` pagination; it is
  marked as nearing end of support in favour of Insights exports.
- Forensics (matched content) is sensitive data: never paste it into tickets or chat; summarize classifier hits.
