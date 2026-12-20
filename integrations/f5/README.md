# F5 (BIG-IP Advanced WAF / ASM, AFM, Distributed Cloud WAAP): integration pack

Status: `mcp-community` (BIG-IP read-only, small projects) + `api` (iControl REST, Distributed Cloud API)

## Products covered
- BIG-IP Advanced WAF / ASM: security policies, request log (violations, support IDs), IP exceptions.
- BIG-IP AFM (network firewall): address lists, rules, logs. LTM: virtual servers and pools (exposure context).
- F5 Distributed Cloud (XC) WAAP: namespaces, HTTP load balancers, security events (API mapping partly `TODO-verify`).

## MCP servers

No official F5 MCP server for **managing** BIG-IP or XC was found (checked 2026-12). BIG-IP v21 adds MCP
*traffic* support (proxying/securing MCP), which is unrelated to managing BIG-IP from an agent.

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `f5-mcp` | community (owner `f5-rahm`, 6 stars, Apache-2.0) | https://github.com/f5-rahm/f5-mcp | Streamable HTTP (`http://f5mcp:8081/mcp` inside its docker-compose, fronted by `mcpo`) | BIG-IP user/password in `.env` (`F5_HOST`, `F5_USER`, `F5_PASS`); `MCPO_API_KEY` for mcpo | 2026-12 |
| `mcp-bigip` | community (owner `arunhotra`) | https://glama.ai/mcp/servers/arunhotra/mcp-bigip | `TODO-verify` | `TODO-verify` | 2026-12 (not reviewed; README mentions AS3 install/upgrade tools = **writes**) |
| `f5xc-api-mcp` | community (owner `robinmordasiewicz`, 1 star) | https://github.com/robinmordasiewicz/f5xc-api-mcp | stdio (`npx @robinmordasiewicz/f5xc-api-mcp`) | `F5XC_API_URL` + `F5XC_API_TOKEN` (or P12) | 2026-12: **archived 2026-05-26**, exposes create/update/delete; **do not use** |

**`f5-mcp` tools** (README): `obj_list` (`obj_type` required, `obj_name` optional): lists BIG-IP LTM objects.
No write tools documented; the README recommends a read-only BIG-IP user. It does **not** expose ASM events.
> Community server: review `main.py`, pin a commit, run with a read-only (Guest/Auditor) account.

## Setup (community `f5-mcp`, read-only)

Run its docker-compose (see repo), expose the `f5mcp` service locally, then:

### Claude Code
```bash
claude mcp add --transport http f5 "${F5_MCP_URL:-http://localhost:8081/mcp}"
```

### OpenCode (`opencode.json`)
```json
{ "mcp": { "f5": { "type": "remote", "url": "{env:F5_MCP_URL}" } } }
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.f5]
url = "http://localhost:8081/mcp"   # TODO-verify port mapping of your compose file
```
Most F5 work in this pack uses `f5_api.py` (iControl REST) because the MCP option covers only LTM object listing.

## Least privilege

| Profile | BIG-IP role / XC role | Used for |
|---|---|---|
| **Read (tiers R/E)** | BIG-IP **Auditor** (all partitions, read-only) or **Guest**; for ASM request log, **Application Security Operations** read is `TODO-verify` (Auditor normally can read ASM objects) . XC: API token of a user with a read-only (`ves-io-monitor`-type, `TODO-verify` name) role in the app namespaces | MCP, `f5_api.py` reads, dashboards |
| **Response (tier C)** | BIG-IP **Firewall Manager** limited to the partition holding the IR address list (AFM), or **Application Security Editor** for ASM IP exceptions; XC: namespace admin only for the WAF/service-policy objects | `f5_api.py block-ip --execute` after approval |

Use separate accounts (`F5_USER` vs `F5_RESPONSE_USER`); prefer remote auth (TACACS+/LDAP) accounts so they are
audited and can be disabled centrally. Restrict the management interface to the automation host.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `waf.events` | R | API `GET /mgmt/tm/asm/events/requests` (OData `$filter`, `$top`) / `f5_api.py asm-events`; XC security events API `TODO-verify` | ASM request log is local and size-limited; long-term data lives in the SIEM (remote logging profile) |
| `waf.rules` | R | API `GET /mgmt/tm/asm/policies` / `f5_api.py asm-policies`; XC app firewall objects `TODO-verify` | Enforcement mode (transparent vs blocking) matters most |
| `fw.get_rules` | R | API AFM `/mgmt/tm/security/firewall/address-list`, policies `TODO-verify` | |
| `fw.traffic_logs` | R | manual (AFM logs via remote logging → SIEM) | |
| `cloud.inventory` | R | MCP `obj_list` / API `GET /mgmt/tm/ltm/virtual`, `/mgmt/tm/ltm/pool` / `f5_api.py virtuals`, `pools`; XC `GET /api/web/namespaces` | Exposure map: VIP → pool → members |
| `waf.block`, `fw.block_indicator` | C | API `PATCH /mgmt/tm/security/firewall/address-list/~Common~<name>` / `f5_api.py block-ip --execute`; ASM IP exception (`/mgmt/tm/asm/policies/{id}/whitelist-ips` with block flag) + apply-policy task (community-documented, `TODO-verify`) | Address list must be referenced by an AFM deny rule |
| `waf.change_rule` | C | manual / change-managed (ASM policy edit + apply, or AS3 declaration) | Never through an unreviewed MCP |
| `siem.search` | R | manual (ASM/AFM logs in SIEM: `references/queries.md`) | |

## Tier C/D actions reachable through MCP
- `f5-mcp`: none documented (read-only `obj_list`).
- `mcp-bigip` (not reviewed): AS3 install/upgrade tools are configuration changes (tier C, potentially D since AS3
  declarations can replace whole tenants). Block them or do not install.
- `f5xc-api-mcp` (archived): exposes create/update/delete for 1500+ XC API operations: tier C/D. Not recommended.

## Gotchas
- BIG-IP management certificates are often self-signed: set `F5_CA_BUNDLE`; use `--insecure` only in labs.
- Tokens from `/mgmt/shared/authn/login` expire (default 20 min, `TODO-verify`); the script logs in per run.
- `$filter` generically filters by partition only; ASM implements full OData filters, but field names and
  syntax vary across versions (e.g. `enforcementState/rating`): verify on your release.
- AFM address-list `PATCH` **replaces** the `addresses` array: always read-modify-write (the script does).
- ASM policy changes take effect only after **apply-policy**; HA pairs need config sync (auto or manual).
- XC API auth header is `Authorization: APIToken <token>`; tokens inherit the creating user's RBAC.
