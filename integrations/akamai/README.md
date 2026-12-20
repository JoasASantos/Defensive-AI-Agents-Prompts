# Akamai: integration pack

Status: `mcp-official` (Akamai MCP Server, **beta / limited availability**) + `mcp-community` (read-only CDN server) + `api` (EdgeGrid APIs)

## Products covered
- App & API Protector / Kona Site Defender (Application Security configurations, security policies, rate policies, WAF events).
- SIEM Integration API (security events from WAF, Bot Manager, rate controls, Account Protector).
- Network Lists (IP/GEO block and allow lists used by security policies).
- Bot Manager, Account Protector, API Security, Edge DNS, Prolexic, Guardicore segmentation, Network Cloud Firewall:
  available as toolsets in the official MCP server; API coverage in this pack is limited to the three APIs above.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Akamai MCP Server (MCP Gateway) | official, **beta, limited availability** (approved accounts) | Docs: https://techdocs.akamai.com/mcp-server/docs/configure-the-mcp-server-endpoint ; gateway URL copied from **MCP Token Manager → Connect** (search results show `https://mcp.akamai.com/mcp`, `TODO-verify` for your account) | http (remote only, no stdio) | `Authorization: Bearer <MCP token secret>`; optional `X-AKA-MCP-ACCOUNT-SWITCH-KEY` header or `accountSwitchKey` URL param; `codemode=true` URL param optional | 2026-12 |
| `readonly-mcp-akamai` | community (maintainer `desty2k`, 1 star, MIT) | https://github.com/desty2k/readonly-mcp-akamai | stdio (default) | EdgeGrid env vars `AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`, `AKAMAI_CLIENT_SECRET`, `AKAMAI_ACCESS_TOKEN` | 2026-12 |

Other community projects seen in registries (ALECS by `acedergren`, `schwarztim/akamai-mcp-server`,
`deepakjd2004/akamai-mcp-server`) were **not reviewed**; do not use them without a code review.

**Official server tools:** toolsets cover Compute (Linode, read-only), Delivery (Property Manager, Edge Diagnostics,
Reporting, Cloud Certificate Manager) and Security (Account Protector, API Security, Application Security, Bot
Manager, Edge DNS, EAA, GTM, Guardicore, IAM, Network Cloud Firewall, Prolexic, Shield NS53, Zone Protection).
Akamai says the tool list changes often; individual tool names are **`TODO-verify`**: read them in the MCP Token
Manager (where each tool can be allowed or blocked) or with `/mcp` in Claude Code. Whether Security tools include
write operations is not stated in the docs: assume yes and gate.

**Community server tools** (from its README, all read-only; the client refuses POST except Akamai's error
translator): `search_properties`, `get_property_details`, `get_property_rules`, `get_property_activations`,
`list_dns_zones`, `search_dns_records`, `list_edgeworkers`, `list_edgeworker_versions`, `get_edgeworker_files`,
`get_edgeworker_file`, `search_edgeworker_code`, `search_network_lists`, `get_network_list`, `list_groups`,
`list_cp_codes`, `translate_error_code`.
> Community server: review the code, pin a version (`uvx readonly-mcp-akamai==<version>`), use a READ-ONLY API client.

## Setup

### Claude Code
```bash
# Official (beta): URL and token from MCP Token Manager
claude mcp add --transport http akamai "${AKAMAI_MCP_URL}" --header "Authorization: Bearer ${AKAMAI_MCP_TOKEN}"
# Community read-only server
claude mcp add akamai-readonly --env AKAMAI_HOST=${AKAMAI_HOST} --env AKAMAI_CLIENT_TOKEN=${AKAMAI_CLIENT_TOKEN} \
  --env AKAMAI_CLIENT_SECRET=${AKAMAI_CLIENT_SECRET} --env AKAMAI_ACCESS_TOKEN=${AKAMAI_ACCESS_TOKEN} \
  -- uvx readonly-mcp-akamai
```

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "akamai": {
      "type": "remote",
      "url": "{env:AKAMAI_MCP_URL}",
      "headers": { "Authorization": "Bearer {env:AKAMAI_MCP_TOKEN}" }
    },
    "akamai-readonly": {
      "type": "local",
      "command": ["uvx", "readonly-mcp-akamai"],
      "environment": {
        "AKAMAI_HOST": "{env:AKAMAI_HOST}", "AKAMAI_CLIENT_TOKEN": "{env:AKAMAI_CLIENT_TOKEN}",
        "AKAMAI_CLIENT_SECRET": "{env:AKAMAI_CLIENT_SECRET}", "AKAMAI_ACCESS_TOKEN": "{env:AKAMAI_ACCESS_TOKEN}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.akamai]
url = "https://mcp.akamai.com/mcp"          # TODO-verify: use the URL from MCP Token Manager
bearer_token_env_var = "AKAMAI_MCP_TOKEN"

[mcp_servers.akamai-readonly]
command = "uvx"
args = ["readonly-mcp-akamai"]
env_vars = ["AKAMAI_HOST", "AKAMAI_CLIENT_TOKEN", "AKAMAI_CLIENT_SECRET", "AKAMAI_ACCESS_TOKEN"]
```
(Akamai's docs give no Codex example; key names depend on your Codex version: `TODO-verify`.)

## Least privilege

| Profile | Grants | Used for |
|---|---|---|
| **MCP token (read)** | In MCP Token Manager allow only read tools of the needed products; token lifetime 30 days–24 months (pick short) | Investigation through MCP |
| **Read API client (tiers R/E)** | Identity & Access Management → API client with **SIEM: READ-ONLY**, **Application Security: READ-ONLY**, **Network Lists: READ-ONLY**, Property Manager read for the community server | `akamai_api.py`, SIEM connector, dashboards |
| **Response API client (tier C)** | **Network Lists: READ-WRITE** (append + activate) scoped to the IR block lists' group; Application Security READ-WRITE only for an approved change process | `akamai_api.py append-network-list / activate-network-list --execute` |

Note: Akamai Reporting operations need READ-WRITE even for queries (403 with READ-ONLY): do not grant it to the
read client unless you need reporting, and if you do, block reporting write tools in the MCP Token Manager.
Account switching is not supported for AnswerX, API Security, Guardicore, Linode and Zone Protection: those need a separate token.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `waf.events` | R | API `GET /siem/v1/configs/{configId}` / `akamai_api.py siem-events` / official MCP (Application Security toolset, `TODO-verify`) | 12 h replay window; SIEM integration must be enabled per security config |
| `waf.rules` | R | API `GET /appsec/v1/configs`, `.../security-policies`, `.../rate-policies`, export / official MCP (`TODO-verify`) | Export is the full truth of rules, exceptions, rate and bot settings |
| `waf.block` | C | API Network Lists `POST /network-list/v2/network-lists/{id}/append` + `.../environments/{env}/activate` | List must already be referenced by the security policy's IP/Geo firewall |
| `waf.change_rule` | C | API `POST /appsec/v1/activations` after editing a new config version / Control Center | Change-managed; staging first |
| `fw.block_indicator` | C | Same as `waf.block` | Edge only (HTTP traffic to Akamai properties) |
| `cloud.inventory` | R | community `search_properties`, `get_property_details`, `list_dns_zones`, `search_dns_records` | Exposure review, origins |
| `ndr.flows` | R | Guardicore (official MCP toolset, `TODO-verify`) / Guardicore console | Segmentation flow data |
| `dns.logs` | R | manual (Edge DNS / Shield NS53 logs via DataStream, `TODO-verify`) | |
| `siem.search` | R | manual | Query SIEM-ingested Akamai events (`references/queries.md`) |

## Tier C/D actions reachable through MCP
- **Official server:** Application Security, Network Cloud Firewall, Edge DNS, Bot Manager, GTM, IAM and Property
  Manager toolsets may include writes (activations, list edits, DNS record changes, IAM changes); the docs do not
  enumerate them. Block write tools in the MCP Token Manager, and keep any remaining write tool on "ask" in the
  client. DNS zone/record deletion and IAM user changes are tier **D**.
- **Community server:** none (read-only by design).

## Gotchas
- **SIEM API**: replay only the last **12 hours**; offset mode and time mode (`from`/`to`, epoch seconds), time mode
  wins if both are sent; response is **one JSON object per line** with an **offset context** object on the last line
  (`offset`, `total`, `limit`). `attackData.rule*` fields are URL-encoded, `;`-separated, base64 chunks.
- SIEM API has no enforced rate limit, but Akamai asks for **≤ 1 call per second** and recommends polling every 60 s.
- EdgeGrid signing needs the clock within **30 seconds** of real time; re-sign on redirects.
- Network list changes take effect only after **activation** (staging, then production); activation takes minutes.
- MCP token secret is shown once; expired tokens disable integrations silently.
