# Zscaler (ZIA, ZPA, ZDX, Z-Insights): integration pack

Status: `mcp-official` (public preview). Checked: 2026-12.

## Products covered
- **ZIA** (Zscaler Internet Access): SWG / cloud proxy, URL filtering, Cloud Firewall, sandbox, ATP denylist.
- **ZPA** (Zscaler Private Access): ZTNA application segments, access policies, connectors.
- **ZDX** (Digital Experience): device and application telemetry, ZDX alerts.
- **Z-Insights** analytics (web traffic, threats, firewall, shadow IT) and **ZCC** (Client Connector) device inventory.

Raw transaction logs (web, firewall, DNS) are **not** exposed by the ZIA REST API: they are streamed by
NSS / Cloud NSS to your SIEM. Search them with `siem.search` (see `skills/vendors/zscaler/references/queries.md`).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| zscaler-mcp-server (`zscaler-mcp` on PyPI, `zscaler/zscaler-mcp-server` on Docker Hub) | official (Zscaler, public preview, "not for production") | https://github.com/zscaler/zscaler-mcp-server · docs https://zscaler-mcp-server.readthedocs.io/en/latest/ | stdio (default), `sse`, `streamable-http` | OneAPI OAuth2 client credentials (ZIdentity): `ZSCALER_CLIENT_ID`, `ZSCALER_CLIENT_SECRET` (or `ZSCALER_PRIVATE_KEY`), `ZSCALER_VANITY_DOMAIN`, `ZSCALER_CUSTOMER_ID` (ZPA), `ZSCALER_CLOUD` (only `beta`) | 2026-12 |

Key facts from the README:
- **Write tools are off by default.** They need `--enable-write-tools` (or `ZSCALER_MCP_WRITE_ENABLED=true`)
  **and** an allowlist `--write-tools` / `ZSCALER_MCP_WRITE_TOOLS` (wildcards, e.g. `zia_*`). Without the
  allowlist zero write tools are registered. Delete operations always ask for confirmation.
- Service selection: `--services zia,zpa,zdx` (also `zcc`, `zid`, `zins`, `zeasm`, `ztw`, `zcell`, `zms`).
- Meta tools: `zscaler_list_toolsets`, `zscaler_get_toolset_tools`, `zscaler_enable_toolset`.
- Naming pattern: `{service}_{verb}_{resource}` (examples in the README: `zia_list_locations`,
  `zpa_list_application_segments`, `zpa_get_application_segment`, `zdx_list_devices`, `zcc_list_devices`).

Tool names used below were copied from the README and the Read the Docs tool pages (ZIA, ZDX, Z-Insights).
The docs list some ZIA tools as multi-operation tools (`zia_url_categories`, `zia_users`, `zia_cloud_firewall_rule`,
`zia_atp_malicious_urls`, `zia_activation`, `zia_sandbox_info`) while the README shows the `{service}_{verb}_{resource}`
style: **list the tools your installed version actually registers** (`/mcp` in Claude Code, or call
`zscaler_get_toolset_tools`) and adjust `capabilities.yaml`. Anything not confirmed is marked `TODO-verify`.

## Setup

Create a `.env` (never commit it):
```
ZSCALER_CLIENT_ID=...
ZSCALER_CLIENT_SECRET=...
ZSCALER_VANITY_DOMAIN=yourcompany
ZSCALER_CUSTOMER_ID=...        # ZPA only
```

**Claude Code**
```bash
# official plugin (per README)
claude plugin install zscaler
# or as a plain MCP server, read-only, limited services
claude mcp add zscaler -- uvx --env-file /abs/path/.env zscaler-mcp --services zia,zpa,zdx,zins
```
Or copy `mcp.json` from this folder into `.mcp.json`.

**OpenCode** (`opencode.json`)
```json
{
  "mcp": {
    "zscaler": {
      "type": "local",
      "command": ["uvx", "--env-file", "/abs/path/.env", "zscaler-mcp", "--services", "zia,zpa,zdx,zins"],
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)
```toml
[mcp_servers.zscaler]
command = "uvx"
args = ["--env-file", "/abs/path/.env", "zscaler-mcp", "--services", "zia,zpa,zdx,zins"]
```

**Docker:** `docker run --rm -i --env-file /abs/path/.env zscaler/zscaler-mcp-server:latest`.

## Least privilege
Create API clients in **ZIdentity → Integration → API Clients** and attach API resources with admin roles:
- **Read client** (tiers R/E): ZIA admin role with *View Only* for policy, URL categories, users, firewall,
  sandbox; ZPA read-only role; ZDX read-only. Use it for MCP (write disabled) and for `zscaler_api.py`.
- **Response client** (tier C): a separate client whose ZIA role can edit Advanced Threat Protection
  (malicious URL denylist), custom URL categories and activate changes. Export it as
  `ZSCALER_RESPONSE_CLIENT_ID` / `ZSCALER_RESPONSE_CLIENT_SECRET`. Exact role/permission names: `TODO-verify`
  in your ZIdentity admin console.
- For the MCP server in response mode, allowlist only the specific write tools you need, e.g.
  `ZSCALER_MCP_WRITE_TOOLS="zia_atp_malicious_urls"` (`TODO-verify` that tool name accepts writes in your version).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `proxy.logs` | R | manual / `siem.search` | ZIA web logs come from NSS/Cloud NSS; no REST log search |
| `fw.traffic_logs` | R | manual / `siem.search` | ZIA firewall NSS feed |
| `dns.logs` | R | manual / `siem.search` | ZIA DNS NSS feed |
| `fw.get_rules` | R | `zia_cloud_firewall_rule` (MCP) · API `GET /zia/api/v1/firewallFilteringRules` | Also `zia_cloud_firewall_dns_rule`, `zia_cloud_firewall_ips_rule` |
| `waf.rules` / URL policy | R | `zia_url_categories`, `zia_ssl_inspection_rules` (MCP) · API `GET /zia/api/v1/urlCategories` | URL filtering rules: `TODO-verify` tool name |
| `ti.lookup` (URL category) | E | API `POST /zia/api/v1/urlLookup` | Classification only; no external sharing |
| `sandbox.submit` (report) | R | `zia_sandbox_info` (MCP) · API `GET /zia/api/v1/sandbox/report/{md5}` | Submitting files is tier E and needs the Sandbox token; ask first |
| `idp.get_user` / `user.lookup` | R | `zia_users`, `zia_user_groups`, `zia_user_departments` (MCP) · API `GET /zia/api/v1/users` | ZIA user directory (synced from IdP) |
| `asset.lookup` | R | `zcc_list_devices`, `zdx_active_devices` (MCP) · API `GET /zdx/v1/devices` | Device, user, OS, client version |
| `siem.get_alert` | R | `zdx_list_alerts`, `zdx_list_historical_alerts` (MCP) · API `GET /zdx/v1/alerts/ongoing` | ZDX alerts are experience/health alerts, not threat alerts |
| Threat analytics | R | `zins_get_cyber_incidents`, `zins_get_threat_class`, `zins_get_threat_super_categories`, `zins_get_cyber_incidents_by_threat_and_app` | Aggregates for dashboards |
| `cloud.audit_logs` | R | API `POST/GET /zia/api/v1/auditlogEntryReport` | Admin audit log (async CSV report) |
| `fw.block_indicator` | C | `zia_atp_malicious_urls` (MCP, write) · API `POST /zia/api/v1/security/advanced/blacklistUrls?action=ADD_TO_LIST` + `POST /zia/api/v1/status/activate` | Changes are not live until activation |
| `fw.change_rule` | C | `zia_cloud_firewall_rule` (MCP, write) · API `PUT /zia/api/v1/firewallFilteringRules/{id}` (`TODO-verify`) | Change control required |
| ZPA segment change | C | `zpa_update_application_segment` / `zpa_delete_application_segment` (MCP) | Delete is tier D |

## Tier C/D actions exposed by the MCP server (gate or deny)
Only registered when write mode + allowlist are set. Deny these in client permissions unless a playbook needs them:
- ZIA: `zia_activation` (activates **all** pending changes of the tenant: tier C, coordinate with admins),
  `zia_atp_malicious_urls` (write), `zia_url_categories` (write), `zia_cloud_firewall_rule` (write),
  `zia_create_rule_label`, `zia_create_ssl_inspection_rule`, `zia_update_ssl_inspection_rule`,
  `zia_bulk_update_shadow_it_apps`.
- ZPA: `zpa_create_application_segment`, `zpa_update_application_segment`, `zpa_delete_application_segment` (tier D),
  and any `zpa_create_*` / `zpa_delete_*` allowed by wildcard.
- Prefer exact names in `ZSCALER_MCP_WRITE_TOOLS`; never `*`.

## Gotchas
- **Activation:** ZIA config changes stay pending until `POST /zia/api/v1/status/activate`. Activation applies
  every admin's pending changes, not only yours: check `GET /zia/api/v1/status` and coordinate.
- **Clouds:** OneAPI base `https://api.zsapi.net` (production; `https://api.<cloud>.zsapi.net` for others),
  token at `https://<vanity>.zslogin.net/oauth2/v1/token`; government clouds use `zidentitygov.net` /
  `zidentitygov.us` and `api.zscalergov.net` / `api.zscalergov.us`. Tenants not migrated to ZIdentity still
  use the legacy per-cloud APIs (`zsapi.<cloud>.net/api/v1`, obfuscated API key session): `TODO-verify` your tenant.
- **Rate limits:** OneAPI returns 429 with `x-ratelimit-reset`; legacy ZIA uses `Retry-After`. ZIA `urlLookup`
  takes at most 100 URLs per call in the SDK (it chunks and sleeps 1 s).
- **Logs:** no REST access to web/firewall/DNS transactions; retention in the ZIA UI is limited (Insights
  6 months, `TODO-verify` for your SKU). Hunt in the SIEM fed by NSS.
- **Preview:** the MCP server is labelled public preview; pin a version (`uvx zscaler-mcp@<version>`).
