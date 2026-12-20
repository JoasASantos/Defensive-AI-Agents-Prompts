# Imperva (Thales) integration pack

Status label: **`mcp-official`** (beta, read-only)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Imperva Cloud Application
Security (Cloud WAF), now part of Thales. The operating skill is `skills/vendors/imperva/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Imperva Cloud WAF (Cloud Application Security) | Sites, domains, security policies and rules, visit logs with security filters, ACL blocks |
| Attack Analytics | Incident clustering of WAF events (hosted MCP toolset; REST paths `TODO-verify`) |
| Cloud WAF SIEM log integration | Raw security event logs (CEF/LEEF/W3C) pushed to your SIEM; query them there |

Not covered: on-prem Imperva WAF Gateway / SecureSphere (different API, `https://<mx>:8083/SecureSphere/api`),
Imperva Data Security Fabric, DDoS for Networks.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Imperva Cloud WAF MCP Server (`ghcr.io/thalesgroup/imperva-cloud-waf-mcp-server`) | official (Thales, beta, read-only) | https://github.com/ThalesGroup/imperva-cloud-WAF-MCP-server | stdio (default); streamable HTTP with `STDIO=false` | `API_ID`, `API_KEY` (Imperva API ID / key) | 2026-12 (commit aef1a70, 9 stars, Apache-2.0) |
| Imperva Remote MCP Server (hosted) | official (beta) | `https://mcp.imperva.com/mcp` (announced at https://securityboulevard.com/2026/12/a-new-way-to-work-with-imperva/) | remote, `TODO-verify` | API ID + API key tied to an Imperva role (OAuth planned) | 2026-12 |

Notes:
- **Tool names (local server)** were copied from the source (`src/cwaf_external_mcp/server.py`, `@cwaf_mcp.tool()`):
  `get_rules_of_account_tool`, `get_polices_of_account_by_filter_tool` (spelled "polices" in source),
  `get_domains_by_filters_tool`, `get_sites_details_of_a_given_account_tool`. The README shows shorter names
  (`get_sites_tool`, ...): trust the live `tools/list` (`/mcp` in Claude Code).
- The local server is **read-only**: creating or changing sites, policies or rules is done in the console or API.
- The hosted server has "six read-only toolsets" including Attack Analytics, Cloud WAF Configuration,
  Documentation Search and Management; tool names and header format are `TODO-verify` (list them after
  connecting).
- HTTP mode of the local server refuses to start without caller auth (`AUTH_MODE=plugin` + `AUTH_PROVIDER`)
  unless `ALLOW_UNAUTHENTICATED_HTTP=true`; it binds `HTTP_HOST=127.0.0.1` by default. Keep stdio.
- No community MCP server with meaningful activity found (2026-12). Pipedream offers a generic hosted
  Imperva WAF connector: third-party, not mapped.

## Setup

Create API credentials in the Imperva console (**Account → Account Management → API Keys**), for a user or API
client with a read-only role (see least privilege). Keep them in your environment or a secret manager.

```bash
export IMPERVA_API_ID=...       # read credentials
export IMPERVA_API_KEY=...
export IMPERVA_ACCOUNT_ID=...   # caid (optional for single-account users)
```

### Claude Code

```bash
claude mcp add imperva -s project -e API_ID='${IMPERVA_API_ID}' -e API_KEY='${IMPERVA_API_KEY}' \
  -- docker run --rm -i -e API_ID -e API_KEY ghcr.io/thalesgroup/imperva-cloud-waf-mcp-server:latest
```

Or copy `mcp.json` into the project's `.mcp.json`. Pin an image digest instead of `latest` in production (the
upstream example uses `--pull always` with `latest`). Tools appear as `mcp__imperva__get_sites_details_of_a_given_account_tool` etc.

Hosted server (beta): `claude mcp add --transport http imperva-remote https://mcp.imperva.com/mcp --header ...`
— the header names for API ID / key are `TODO-verify` in Imperva's onboarding page.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "imperva": {
      "type": "local",
      "command": ["docker", "run", "--rm", "-i", "-e", "API_ID", "-e", "API_KEY", "ghcr.io/thalesgroup/imperva-cloud-waf-mcp-server:latest"],
      "environment": {"API_ID": "{env:IMPERVA_API_ID}", "API_KEY": "{env:IMPERVA_API_KEY}"}
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.imperva]
command = "docker"
args = ["run", "--rm", "-i", "-e", "API_ID", "-e", "API_KEY", "ghcr.io/thalesgroup/imperva-cloud-waf-mcp-server:latest"]
env_vars = ["API_ID", "API_KEY"]   # export API_ID / API_KEY from IMPERVA_* before launch
```

## Least privilege

**Read credentials (tiers R/E)**: an API key of a user/API client whose role only grants view permissions
(sites, security settings, policies, Attack Analytics, traffic statistics/visits). Imperva roles are managed
under Account Management → Roles (`TODO-verify` exact permission names in your account).

**Response credentials (tier C)**: separate API key whose role can modify site security settings (ACLs,
rules) and, if used, policies — for the sites in scope only (sub-account scoping helps). Never give agents
account admin, user management, or SSL/certificate permissions.

SIEM log credentials (SIEM API ID / key, log server URL) are separate from the management API keys; they belong
to the log pipeline, not to the agent.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `waf.rules` | R | `get_rules_of_account_tool`, `get_polices_of_account_by_filter_tool`; API `GET /policies/v2/policies`, `POST /api/prov/v1/sites/status` | Site security config (ACLs, WAF rule actions) is in `sites/status` |
| `asset.lookup` | R | `get_sites_details_of_a_given_account_tool`, `get_domains_by_filters_tool` | Protected sites and domains (CNAME, origin) |
| `waf.events` | R | API `POST /api/visits/v1` (`security=` filter); Attack Analytics via hosted MCP (`TODO-verify`) or SIEM logs | Visits API returns at most 100 per page |
| `siem.search` | R | manual: query the Imperva SIEM log stream in your SIEM | Use that SIEM's skill and dialect |
| `waf.block` | C | API `POST /api/prov/v1/sites/configure/acl` `rule_id=api.acl.blacklisted_ips`; or custom rule `RULE_ACTION_BLOCK_IP` via `POST /api/prov/v2/sites/{siteId}/rules` | Script `block-ip` (ACL, merges the existing list) |
| `waf.change_rule` | C | API `POST /api/prov/v1/sites/configure/security`, v2 site rules, `PUT /policies/v2/policies/{id}` | Through change management |

## Tier C/D actions the servers expose (gate or deny)

- Local Thales server: none (read-only by design, 2026-12).
- Hosted Remote MCP: announced as read-only toolsets (`TODO-verify` after connecting; deny any tool whose name
  suggests create/update/delete/purge).

## Gotchas

- **Two hosts:** `https://my.imperva.com` (v1/v2/v3 "prov" APIs, visits, stats) and `https://api.imperva.com`
  (sites-mgmt v3, policies v2/v3, domains). Both accept `x-API-Id` / `x-API-Key` headers.
- **v1 responses use `res`**: HTTP 200 with `"res": <non-zero>` is an error; always check `res` / `res_message`.
- **ACL updates replace the list**: `sites/configure/acl` with `ips=` sets the full denylist (`TODO-verify` in
  docs); read the current list from `sites/status` and merge, as the script does.
- **Visits time ranges are whole days** (`time_range=custom` with `start`/`end` in epoch ms rounds to full days).
- **Rate limits:** not published in the API pages checked (`TODO-verify`); the script backs off on HTTP 429.
- **Data regions:** some accounts store data in a non-default region; the visits API has `use_previous_region`
  (`TODO-verify` semantics).
- **Propagation:** security changes take effect across PoPs within minutes, not instantly; verify with visits.
