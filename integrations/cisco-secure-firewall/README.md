# Cisco Secure Firewall + Cisco Umbrella integration pack

Status label: **`mcp-community`** (Cisco DevNet "community" servers, published under the CiscoDevNet GitHub
org but not supported by Cisco TAC; no Cisco-supported MCP server for FMC event or rule data was found)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Cisco Secure Firewall
(Firewall Threat Defense managed by FMC, cdFMC or FDM) and Cisco Umbrella (DNS-layer security / SIG). The
operating skill is `skills/vendors/cisco-secure-firewall/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Secure Firewall Management Center (FMC, on-prem) REST API | Access policies and rules, objects, managed devices, deployment status; IP blocking through dynamic objects |
| Cloud-delivered FMC (cdFMC) via Security Cloud Control | Same FMC config API behind a regional Security Cloud Control base URL and API token |
| Firepower Device Manager (FDM, single FTD) | Local rules and objects on unmanaged FTDs (`TODO-verify` per version) |
| Cisco Umbrella (Reporting, Policies, Investigate, Deployments APIs) | DNS / proxy / cloud-firewall activity, destination lists (block), domain intel, roaming computers |

Firewall **connection and intrusion events** are not exposed by the FMC REST config API: they leave FMC through
eStreamer, syslog or Security Analytics and Logging into a SIEM. `fw.traffic_logs` therefore resolves to the SIEM
(or Umbrella cloud-firewall activity), not to FMC.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| CiscoFMC-MCP-server-community (`python -m sfw_mcp_fmc.server`) | community (CiscoDevNet org, "community"; Code Exchange published) | https://github.com/CiscoDevNet/CiscoFMC-MCP-server-community | stdio (default), http (`MCP_TRANSPORT=http`, serves `/mcp`, **no auth**) | FMC user/password (`FMC_BASE_URL`, `FMC_USERNAME`, `FMC_PASSWORD`) or per-FMC profile files | 2026-12 (9 stars, last push 2026-06, MIT) |
| fmc-automation-mcp → `mcp_servers/rest-api-mcp` | community (CiscoDevNet org, Apache-2.0, "not supported by Cisco TAC") | https://github.com/CiscoDevNet/fmc-automation-mcp | stdio (default), http | FMC user/password; writes need `FMC_ALLOW_WRITES=true` + signed confirmation token | 2026-12 (0 stars, last push 2026-11) |
| secure-access-mcp-community | community (CiscoDevNet org, Apache-2.0) — **Cisco Secure Access (SSE) tenants**, `api.sse.cisco.com`; not Umbrella | https://github.com/CiscoDevNet/secure-access-mcp-community | streamable HTTP (`http://127.0.0.1:8000/mcp`, bearer `MCP_AUTH_TOKEN`) | OAuth2 client credentials (`SECURE_ACCESS_API_KEY`, `SECURE_ACCESS_API_SECRET`) | 2026-12 (5 stars, last push 2026-09) |
| cisco-umbrella-mcp (MSPbots) | community (third-party, MSP-oriented) | https://github.com/MSPbotsAIFramework/cisco-umbrella-mcp | stdio, http | `UMBRELLA_API_KEY`, `UMBRELLA_KEY_SECRET` | 2026-12 (0 stars, last push 2026-11) |
| Security Cloud Control MCP (hosted) | official (Cisco-hosted) | https://developer.cisco.com/docs/security-cloud-control-mcp/ | remote, `TODO-verify` | `TODO-verify` | 2026-12 |
| daxm/fmcmcp | community (Dax Mickelson; 665+ generated tools) | https://github.com/daxm/fmcmcp | `TODO-verify` | FMC user/password | 2026-12 (0 stars, last push 2026-02) |

Notes:
- **Security Cloud Control MCP** is official, but its public page lists organization/subscription use cases and no
  tool names or firewall operations; do not rely on it for SOC work until the tool list is confirmed (`/mcp` or
  `tools/list`). Cisco's firewall-automation page lists an official Claude Code / Codex **plugin** (`sccfm@sccfm-devkit`,
  https://github.com/CiscoDevNet/sccfm-devkit) that wraps the `sccfm-cli` and Ansible collection for cdFMC; it is
  not an MCP server.
- Community servers: review the code, pin a commit, run with least privilege and a read-only FMC user. Only the
  two CiscoDevNet FMC servers are mapped in `capabilities.yaml`. The secure-access server applies only if you run
  Cisco Secure Access; for classic Umbrella use the API script (the MSPbots server is not mapped).
- Tool names below were copied from each server's README and source (`sfw_mcp_fmc/server.py`,
  `mcp_servers/rest-api-mcp/README.md`, secure-access `README.md`).

### Tools (copied from source)

| Server | Tools |
|---|---|
| CiscoFMC-MCP-server-community (all read-only) | `list_fmc_profiles`, `find_rules_by_ip_or_fqdn`, `find_rules_for_target`, `search_access_rules` |
| rest-api-mcp | Read: `list_fmc_profiles`, `get_inventory`, `search_objects`, `find_object_usage`, `list_access_rules`, `get_deployment_status`, `preview_object_changes`. Write: `apply_object_changes` (Host/Network objects only) |
| secure-access-mcp-community (75 tools; SOC-relevant subset) | `get_activity_dns`, `get_activity_proxy`, `get_activity_firewall`, `get_activity_ip`, `get_activity_intrusion`, `get_activity_amp`, `get_top_threats`, `get_top_destinations`, `investigate_domain`, `get_domain_categorization`, `list_destination_lists`, `get_destinations_in_list`, `search_domain_across_lists`, `list_access_rules`, `list_roaming_computers`; write: `add_destinations_to_list`, `remove_destinations_from_list`, `create_destination_list`, `update_destination_list`, `delete_destination_list`, `create_access_rule` |

## Setup

```bash
export FMC_BASE_URL=https://fmc.example.local    # on-prem FMC
export FMC_USERNAME=svc-agent-ro                 # dedicated API user, read-only role
export FMC_PASSWORD=...                          # from a secret manager
export UMBRELLA_API_KEY=... UMBRELLA_API_SECRET=...   # Umbrella read-only API key
```

### Claude Code

```bash
git clone https://github.com/CiscoDevNet/CiscoFMC-MCP-server-community && cd CiscoFMC-MCP-server-community
git checkout <reviewed-commit> && python -m venv .venv && .venv/bin/pip install -r requirements.txt
claude mcp add cisco-fmc -s project \
  -e MCP_TRANSPORT=stdio -e FMC_BASE_URL='${FMC_BASE_URL}' -e FMC_USERNAME='${FMC_USERNAME}' \
  -e FMC_PASSWORD='${FMC_PASSWORD}' -e FMC_VERIFY_SSL=true \
  -- /abs/path/CiscoFMC-MCP-server-community/.venv/bin/python -m sfw_mcp_fmc.server
```

Or copy `mcp.json` from this folder into `.mcp.json` (adjust the absolute paths). Tools appear as
`mcp__cisco-fmc__search_access_rules`, `mcp__fmc-rest__get_inventory` and so on.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "cisco-fmc": {
      "type": "local",
      "command": ["/abs/path/CiscoFMC-MCP-server-community/.venv/bin/python", "-m", "sfw_mcp_fmc.server"],
      "environment": {
        "MCP_TRANSPORT": "stdio",
        "FMC_BASE_URL": "{env:FMC_BASE_URL}",
        "FMC_USERNAME": "{env:FMC_USERNAME}",
        "FMC_PASSWORD": "{env:FMC_PASSWORD}",
        "FMC_VERIFY_SSL": "true"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.cisco-fmc]
command = "/abs/path/CiscoFMC-MCP-server-community/.venv/bin/python"
args = ["-m", "sfw_mcp_fmc.server"]
cwd = "/abs/path/CiscoFMC-MCP-server-community"
env_vars = ["FMC_BASE_URL", "FMC_USERNAME", "FMC_PASSWORD"]

[mcp_servers.cisco-fmc.env]
MCP_TRANSPORT = "stdio"
FMC_VERIFY_SSL = "true"
```

The rest-api-mcp server is configured the same way from `fmc-automation-mcp/mcp_servers/rest-api-mcp`
(entry point `python -m sfw_mcp_rest`); keep `FMC_ALLOW_WRITES=false` on the
read entry. Both servers' HTTP modes have weak or no client auth: run stdio, or bind to localhost behind an
authenticating proxy.

## Least privilege

**Read credentials (tiers R/E)**
- FMC / cdFMC: a dedicated API user with a custom read-only role (or "Security Analyst (Read Only)"), scoped to the
  needed domain. FMC sessions are per user: use a separate user for scripts and for the UI (Cisco advice), or
  logins kick each other out. cdFMC: a read-only Security Cloud Control API-only user token.
- Umbrella: an API key with Read-Only on `reports` (`reports.granularEvents:read`, `reports.aggregations:read`),
  `policies` (`policies.destinationLists:read`, `policies.destinations:read`), `investigate`
  (`investigate.investigate:read`), `deployments.roamingcomputers:read`.

**Response credentials (tier C)** — separate user/key, separate MCP entry, gated by approval:
- FMC: a custom role limited to object management (dynamic objects / network objects) and, only if rule changes
  are allowed, Access Control Policy modify + Deploy. Never Administrator.
- Umbrella: `policies.destinations:write` on a key used only for the SOC block list.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `fw.get_rules` | R | `search_access_rules`, `find_rules_by_ip_or_fqdn`, `find_rules_for_target` (cisco-fmc); `list_access_rules`, `find_object_usage` (fmc-rest); API `GET .../policy/accesspolicies/{id}/accessrules?expanded=true` | Answers "which rule allows/blocks this IP/FQDN/user" |
| `fw.traffic_logs` | R | manual / SIEM (eStreamer, syslog, SAL); Umbrella `GET /reports/v2/activity/firewall` | FMC REST API has no connection-event endpoint |
| `fw.block_indicator` | C | API: FMC dynamic object mappings `PUT .../object/dynamicobjects/{id}/mappings?action=add`; Umbrella `POST /policies/v2/destinationlists/{id}/destinations`; Secure Access MCP `add_destinations_to_list` | Pre-built block rule referencing the object / list |
| `fw.change_rule` | C | `preview_object_changes` → `apply_object_changes` (fmc-rest, Host/Network objects); API `PUT .../accessrules/{id}` + deployment | Requires deploy; change window |
| `dns.logs` | R | API `GET /reports/v2/activity/dns` (script `umbrella-dns`); Secure Access MCP `get_activity_dns` | |
| `proxy.logs` | R | API `GET /reports/v2/activity/proxy` (script `umbrella-proxy`); Secure Access MCP `get_activity_proxy` | SIG / SWG only |
| `ti.lookup` | E | API Umbrella Investigate `GET /investigate/v2/domains/categorization/{domain}`; Secure Access MCP `investigate_domain` | Public domains only |
| `asset.lookup` | R | `get_inventory` (fmc-rest); API `GET .../devices/devicerecords`; Umbrella `GET /deployments/v2/roamingcomputers` | Firewalls and roaming clients, not a CMDB |
| `siem.search` | R | manual | Firewall events live in the SIEM; use the SIEM's pack |

## Tier C/D actions the servers expose (gate or deny)

- rest-api-mcp: `apply_object_changes` (C). Disabled unless `FMC_ALLOW_WRITES=true`; keep it false on the read
  entry. `preview_object_changes` is read-only (produces a plan + confirmation token).
- secure-access-mcp-community: `add_destinations_to_list`, `remove_destinations_from_list` (C);
  `create_destination_list`, `update_destination_list`, `create_access_rule` (C); `delete_destination_list` (D).
  `SECURE_ACCESS_REQUIRE_CONFIRMATION=true` (default) adds a two-stage commit for destructive tools.
- CiscoFMC-MCP-server-community exposes no write tools.
- The API script's response subcommands (`fmc-block-ip`, `umbrella-block`) are dry runs unless
  `--execute --confirm <target>` is given.

## Gotchas

- **FMC tokens:** `POST /api/fmc_platform/v1/auth/generatetoken` (Basic auth) returns `X-auth-access-token`,
  `X-auth-refresh-token` and `DOMAIN_UUID` headers; the access token lasts 30 minutes and can be refreshed three
  times (`/auth/refreshtoken`). A new login with the same user invalidates the other session.
- **FMC rate limit:** commonly documented as 120 requests per minute per user, HTTP 429 beyond (`TODO-verify` in
  your version's REST API Quick Start Guide). Paginate with `offset`/`limit` (max 1000) and use `expanded=true`
  sparingly.
- **Rule changes need a deployment** to reach FTDs; deployments can briefly interrupt traffic inspection (Snort
  restart for some changes). Dynamic object mappings are designed to apply without a deploy (`TODO-verify` for your
  version and the `propagate` flag).
- **cdFMC:** base `https://api.<region>.security.cisco.com/firewall` (regions us, eu, apj, au, in) with a Security
  Cloud Control bearer token; same `/api/fmc_config/v1/...` paths (`TODO-verify` per region).
- **Umbrella:** single host `https://api.umbrella.com`; token `POST /auth/v2/token` (client credentials, Basic
  auth). Reporting rate limits vary by resource; HTTP 429 means wait at least one second. Destination-list POSTs
  accept at most 500 destinations. Umbrella URL destinations can only go in **Block** lists; IPv4 only in Allow
  lists (Umbrella docs) — block IPs on the firewall, not in DNS policy.
- **Multi-org (MSP) Umbrella:** child-org tokens use the `X-Umbrella-OrgId` header on the token request.
