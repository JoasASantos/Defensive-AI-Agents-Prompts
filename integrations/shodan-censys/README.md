# Shodan + Censys (external exposure intelligence)

Status: `mcp-official` (Censys) · `mcp-community` (Shodan)

## Products covered
- **Shodan**: host search, host details (open ports, banners, vulns), DNS, CVEDB, on-demand scans, network monitoring alerts.
- **Censys Platform** (Global Data API v3): hosts, web properties, certificates, CenQL search and aggregation, host timelines,
  DNS resolution history; plus the Censys ASM and Adversary Investigation (threat hunting) modules where licensed.

Both are used by blue teams for the same jobs: "what does the internet see of us", "what else is on this attacker IP",
"pivot from a C2 banner/JARM/cert to more infrastructure", "is this CVE exposed on our perimeter".

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Censys Platform MCP Server | official | https://docs.censys.com/docs/platform-mcp-server (endpoint `https://mcp.platform.censys.io/platform/mcp/`) | http (streamable) | OAuth (recommended) or `Authorization: Bearer <PAT>` + `X-Organization-ID` | 2026-12 |
| Censys Adversary Investigation (Threat Hunting) MCP | official | https://docs.censys.com/docs/platform-threat-hunting-mcp-server (endpoint `https://mcp.platform.censys.io/threat-hunting/mcp/`) | http | OAuth (recommended) or PAT; needs the Adversary Investigation module | 2026-12 |
| Censys ASM MCP Server | official | https://docs.censys.com/docs/asm-mcp-server (endpoint `https://mcp.asm.censys.io/asm/mcp/`) | http | ASM API key | 2026-12 |
| BurtTheCoder/mcp-shodan (`@burtthecoder/mcp-shodan`) | community (BurtTheCoder, ~200 stars, MIT) | https://github.com/BurtTheCoder/mcp-shodan | stdio (or `httpStream`) | `SHODAN_API_KEY` | 2026-12 |
| Cyreslab-AI/shodan-mcp-server | community | https://github.com/Cyreslab-AI/shodan-mcp-server | stdio | Shodan API key | 2026-12 (tools TODO-verify) |
| nickpending/mcp-censys | community (built on the Censys Python SDK) | https://github.com/nickpending/mcp-censys | stdio | Censys credentials | 2026-12 (tools TODO-verify; prefer the official server) |

No official Shodan MCP server was found (2026-12).

> **Community servers:** review the code, pin a version (`npx -y @burtthecoder/mcp-shodan@<version>`), and run with
> a dedicated key. Shodan keys are account-wide: the same key that searches can also spend scan credits through the
> REST API, even if the MCP server does not expose scans.

### Tool names (copied from the server docs)

**Censys Platform MCP:** `retrieve_cve_details`, `validate_censys_query`, `search_field_help`, `get_query_examples`,
`list_available_data_definition_groups`, `list_available_data_definitions`, `get_data_definition`, `generate_query`,
`investigate_cve`, `investigate_host`, `discover_attack_surface`, `generate_and_search_query`.

**Censys Threat Hunting / ASM MCP:** `TODO-verify`. List them with `/mcp` in Claude Code or an MCP `tools/list` call.

**BurtTheCoder/mcp-shodan (all read-only):** `ip_lookup`, `shodan_search`, `shodan_count`, `domain_info`, `dns_lookup`,
`reverse_dns_lookup`, `cve_lookup`, `cpe_lookup`, `cves_by_product`, `search_filters`, `api_info`.

## Setup

Set secrets in your shell or secret manager, never in files:
```bash
export SHODAN_API_KEY=...            # Shodan account key
export CENSYS_PAT=...                # Censys Personal Access Token (needs the "API Access" role)
export CENSYS_ORG_ID=...             # Censys organization UUID
```

### Claude Code
```bash
# Censys (official, OAuth; run /mcp to log in)
claude mcp add --transport http censys-platform https://mcp.platform.censys.io/platform/mcp/
# Censys with a PAT instead of OAuth (headless)
claude mcp add --transport http censys-platform https://mcp.platform.censys.io/platform/mcp/ \
  --header "Authorization: Bearer ${CENSYS_PAT}" --header "X-Organization-ID: ${CENSYS_ORG_ID}"
# Shodan (community)
claude mcp add --transport stdio --env SHODAN_API_KEY=${SHODAN_API_KEY} shodan -- npx -y @burtthecoder/mcp-shodan
```
Or merge `integrations/shodan-censys/mcp.json` into your project `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "censys-platform": {
      "type": "remote",
      "url": "https://mcp.platform.censys.io/platform/mcp/",
      "headers": { "Authorization": "Bearer {env:CENSYS_PAT}", "X-Organization-ID": "{env:CENSYS_ORG_ID}" }
    },
    "shodan": {
      "type": "local",
      "command": ["npx", "-y", "@burtthecoder/mcp-shodan"],
      "environment": { "SHODAN_API_KEY": "{env:SHODAN_API_KEY}" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.shodan]
command = "npx"
args = ["-y", "@burtthecoder/mcp-shodan"]
# Codex does not expand ${VAR} inside `env`; keep the key out of this file. Either pass it through from the
# launching shell (`env_vars = ["SHODAN_API_KEY"]`, TODO-verify against your Codex version) or use a wrapper script.
env_vars = ["SHODAN_API_KEY"]

[mcp_servers.censys-platform]
url = "https://mcp.platform.censys.io/platform/mcp/"
# Codex remote servers: OAuth via `codex mcp login censys-platform`, or a bearer token env var:
bearer_token_env_var = "CENSYS_PAT"
# X-Organization-ID header support for Codex remote servers: TODO-verify (use OAuth if headers are not supported)
```

## Least privilege
| Use | Shodan | Censys |
|---|---|---|
| Read / enrich (tiers R, E) | Dedicated API key for the agent; plan without scan credits if possible | PAT of a user with only the **API Access** role in the org; prefer OAuth so the grant can be revoked under *Connected Applications* |
| Active / config actions (on-demand scans, network alerts, Live Rescan, collections changes) | Separate key held by the ASM owner; never give it to an autonomous agent | Separate user/PAT; Live Rescan and collection edits only by humans |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` | E | `ip_lookup` (Shodan); `investigate_host` (Censys); API `GET /shodan/host/{ip}`, `GET /v3/global/asset/host/{ip}` | Lookups of **your own** or public IPs only. Do not look up internal names. |
| `ti.lookup` (pivot/hunt) | E | `shodan_search`, `shodan_count`; `generate_and_search_query`; API `POST /v3/global/search/query` | Pivot on banner, JARM, favicon hash, cert fingerprint |
| `dns.logs` (passive DNS) | R | `domain_info`, `dns_lookup`, `reverse_dns_lookup`; API `/dns/domain/{domain}`, Censys DNS resolution endpoints | Historical, not your resolver logs |
| `vuln.intel` | E | `cve_lookup`, `cpe_lookup`, `cves_by_product` (Shodan CVEDB); `retrieve_cve_details`, `investigate_cve` (Censys) | Combine with EPSS + KEV |
| `vuln.findings` | R | `discover_attack_surface` (Censys); Shodan `vulns` field in host data; Censys ASM MCP (TODO-verify) | External, unauthenticated observation; not a scanner finding. Confirm with your VM tool. |
| `cloud.inventory` (external exposure) | R | Censys ASM MCP (TODO-verify); Shodan `net:`/`org:` queries | Exposure view of your ranges |
| `asset.lookup` | R | manual | Shodan/Censys know nothing about owners; join with CMDB |

## Tier C/D and state-changing actions to gate or deny
None of the MCP tools listed above change state. The **REST APIs** do:
- Shodan `POST /shodan/scan` (on-demand scan, spends scan credits, sends traffic to the target): treat as **C**; deny in agent permissions.
- Shodan `POST /shodan/alert`, `DELETE /shodan/alert/{id}`, notifier `POST/PUT/DELETE /notifier`: monitoring configuration, human only.
- Censys Live Rescan (`v3-globaldata-scans-rescan`), collection create/update/delete: human only.
- The bundled script `shodan_censys_api.py` exposes none of these.

## Gotchas
- **Credits:** Shodan host search spends 1 query credit when the query has a filter or past page 1; `host/count` is free;
  `dns/domain` costs 1 credit. Prefer `count` + facets for scoping before `search`.
- **Censys rate limits:** concurrency per org (Free/Starter 1, Search/Core 25, HTTP 429), 25 RPS per client IP with burst 125 (HTTP 503).
  The host enrichment endpoint is exempt from the concurrency limit.
- **Censys org ID:** without `X-Organization-ID`/`organization_id`, requests use the user's free wallet.
- **Legacy Censys Search (v2, `search.censys.io/api/v2`)** is a different API and query language; convert queries with
  the CenQL converter endpoint. This pack targets the Platform API.
- **Data freshness:** both services show observed state at scan time; verify with a fresh look before acting (or ask the
  asset owner), and record the `last_updated`/`timestamp` field in evidence.
- **OPSEC:** Shodan/Censys lookups are passive (no traffic to the target). On-demand scans and rescans are **not**.
