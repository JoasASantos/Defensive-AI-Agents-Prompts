# OpenCTI integration pack

Status: `mcp-official` (via Filigran XTM One) + `mcp-community`

## Products covered
- **OpenCTI** (Filigran) 6.x / 7.x: STIX 2.1 knowledge graph (indicators, observables, malware, intrusion sets,
  threat actors, campaigns, attack patterns, vulnerabilities, reports), cases (Incident Response, RFI, RFT),
  notes, sightings, relationships. GraphQL API.
- **XTM One** (Filigran AI layer) only as the host of the official MCP endpoint.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| OpenCTI MCP server in XTM One | official (Filigran; works with XTM One Community Edition) | https://filigran.io/docs/xtm-one/use/in-opencti/ (old link docs.opencti.io/latest/deployment/mcp-server redirects here). Endpoint `https://<xtm-one-host>/mcp/opencti` | remote HTTP (exact transport not stated in docs: TODO-verify, streamable HTTP assumed) | `Authorization: Bearer <XTM One personal API key>`; acts with **your** OpenCTI rights | 2026-12 |
| `Spathodea-Network/opencti-mcp` | community (~44 stars, Node.js) | https://github.com/Spathodea-Network/opencti-mcp | stdio (`node build/index.js`) | `OPENCTI_URL`, `OPENCTI_TOKEN` | 2026-12 |
| `Space-C0wboy/OpenCTI-MCP-Server` | community (Python, MIT) | https://github.com/Space-C0wboy/OpenCTI-MCP-Server | stdio | URL + token | 2026-12 |
| `AppliedIR/sift-mcp` (absorbed `scriptedstatement/opencti-mcp`, 32 tools, read-only mode) | community | https://github.com/AppliedIR/sift-mcp (TODO-verify path) | stdio | URL + token | 2026-12 |
| `CooperCyberCoffee/opencti_mcp_server`, `DarkAngel-agents/opencti-mcp` | community | https://glama.ai/mcp/servers/CooperCyberCoffee/opencti_mcp_server, https://github.com/DarkAngel-agents/opencti-mcp | stdio / HTTP | URL + token | 2026-12 |

Community server warning: review the code, pin a commit, run with a read-only OpenCTI user token.

**Official endpoint prerequisites (from Filigran docs):** the platform must be registered with XTM One (else 404),
an admin must keep **Administration > Settings > Integrations > MCP Endpoint > Platform MCP Servers** on (else 403),
and the user needs an XTM One personal API key (else 401). Documented with XTM One 1.261215.2 / OpenCTI 7.261210.0.

**Official tool names are not published.** The docs list groups: search and read (keyword search, entities,
relationships, observables, container content, statistics, history); create (entities, observables, indicators,
relationships, reports, cases, groupings, notes); change (fields, labels, markings, container content,
promote observable to indicator, **deletion**). No admin tools. Run `/mcp` or `tools/list` and fill in
`capabilities.yaml`.

Community `Spathodea-Network/opencti-mcp` tools (README): `get_latest_reports`, `get_report_by_id`, `search_malware`,
`search_indicators`, `search_threat_actors`, `get_user_by_id`, `list_users`, `list_groups`, `list_attack_patterns`,
`get_campaign_by_name`, `list_connectors`, `list_status_templates`, `get_file_by_id`, `list_files`,
`list_marking_definitions`, `list_labels`. (`list_users`/`list_groups` expose directory data: deny if not needed.)

## Setup

### Claude Code
```bash
# Official (XTM One)
claude mcp add --transport http opencti "${XTM_ONE_URL}/mcp/opencti" --header "Authorization: Bearer ${XTM_ONE_API_KEY}"
# Community (stdio), after cloning and building at a pinned commit
claude mcp add opencti-community --env OPENCTI_URL=${OPENCTI_URL} --env OPENCTI_TOKEN=${OPENCTI_TOKEN} -- node /opt/opencti-mcp/build/index.js
```

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "opencti": {
      "type": "remote",
      "url": "https://xtm-one.example.com/mcp/opencti",
      "headers": { "Authorization": "Bearer {env:XTM_ONE_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.opencti]
url = "https://xtm-one.example.com/mcp/opencti"
bearer_token_env_var = "XTM_ONE_API_KEY"   # TODO-verify key name for your Codex version
```

## Least privilege
- The official endpoint acts **as the user** who owns the XTM One key. Create a dedicated OpenCTI user for the agent
  with a role limited to **Access knowledge** (and **Access exploration** if needed), no **Create/Update/Delete
  knowledge**, no **Manage cases** for read-only use. Restrict it to the right organisations / marking
  definitions (max TLP and PAP it may see).
- **Write user (cases, notes, sightings):** separate key with **Create / Update knowledge** and **Access cases /
  Manage cases**, without **Delete knowledge**. Use it only when the case-management flow is approved.
- Never give the agent **Bypass**, **Manage platform** or connector rights.
- API scripts: user token from **Profile > API access** (`flgrn_octi_tkn_…`), role must allow token usage.
  Prefer an expiring token (30/60/90 days).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` | R | XTM One search/observable tools (TODO-verify); community `search_indicators`; API `stixCyberObservables`, `indicators` | Internal TIP |
| `ti.reports` | R | XTM One entity/container tools (TODO-verify); community `get_latest_reports`, `search_threat_actors`, `list_attack_patterns`; API `reports`, `intrusionSets`, `threatActors`, `malwares` | |
| `case.search` / `case.get` | R | TODO-verify; API `caseIncidents` | OpenCTI "Incident response" cases |
| `case.create` / `case.update` / `case.comment` | R* | XTM One create/change tools (TODO-verify) | Writes go to live knowledge (no draft) |
| `edr.add_ioc_block`, `fw.block_indicator` | C | manual | Only where stream connectors push OpenCTI indicators to controls: creating or promoting an indicator can become a block |

## Tier C/D actions exposed by the official server (gate or deny)
| Tool group | Risk | Suggested policy |
|---|---|---|
| Create indicator / promote observable to indicator | Connectors may push to EDR, firewall, SIEM watchlists | tier C: ask every time |
| Change markings / labels | Can widen sharing (TLP) | ask |
| Create / change entities, relationships, reports | Pollutes shared knowledge | ask |
| **Delete** (entities, relationships) | Hard to reverse | **deny** (tier D) |

Add the exact tool names to your client's deny / ask lists after running `tools/list`.

## Gotchas
- GraphQL accepts only `POST /graphql`; GET returns 405. Introspection is off by default: schema at `$OPENCTI_URL/schema`.
- Pagination: `first` (default 500, capped at 5,000) + `after` = previous `pageInfo.endCursor`; keep `orderBy`/`filters` constant.
- Filters (6.x+) are a `FilterGroup` `{mode, filters:[{key, values, operator, mode}], filterGroups:[]}`;
  the 5.x `filters: [{key, values}]` list syntax no longer works.
- Rate protection: default per client address + user agent; HTTP 429 `Too many requests`. Payload limit 10 MB.
- Indicator `x_opencti_score` (0–100) and `valid_until` matter: expired or low-score indicators should not drive blocks.
- Large instances: `globalCount` on lists tells you the size before you page through everything.
