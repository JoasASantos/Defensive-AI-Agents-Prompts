# MISP integration pack

Status: `mcp-official` (read-only, early release) + `mcp-community`

## Products covered
- **MISP** (Malware Information Sharing Platform) REST API: events, attributes, objects, sightings, tags,
  taxonomies, galaxies, feeds, warninglists. Any self-hosted or community-hosted MISP 2.4/2.5.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `misp-mcp` (MISP project) | official (MISP GitHub org; v0.1.0, ~18 stars) | https://github.com/MISP/misp-mcp | stdio (`misp-mcp` command) | `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFYCERT` | 2026-12 |
| `misp-galaxy-mcp` (MISP project) | official, galaxy knowledge base only (no instance access) | linked from https://github.com/MISP/misp-mcp/releases (TODO-verify repo URL) | stdio | none | 2026-12 |
| `solomonneas/misp-mcp` (npm `misp-mcp@2.0.0`) | community (solomonneas, ~2 stars) | https://github.com/solomonneas/misp-mcp | stdio, HTTP (`MISP_MCP_HTTP_TOKEN`) | `MISP_URL`, `MISP_API_KEY`; writes gated by `MISP_ALLOWED_MUTATIONS` | 2026-12 |
| `bornpresident/MISP-MCP-SERVER` | community (Python, low activity) | https://github.com/bornpresident/MISP-MCP-SERVER | stdio | URL + key | 2026-12 |
| `ppcvote/misp-mcp-server` | community (~1 star; adds an output scanner for injection patterns) | https://glama.ai/mcp/servers/ppcvote/misp-mcp-server | stdio | URL + key | 2026-12 |

Name clash: the official PyPI package and the community npm package are both called `misp-mcp`. Install the one
you mean explicitly (`pip install misp-mcp` = official; `npm i misp-mcp@2.0.0` = community).

Community server warning: review the code, pin a version or commit, run with a read-only key. The community
TypeScript server exposes 42 tools including writes; only five are named publicly (`misp_search_events`,
`misp_search_attributes`, `misp_get_attribute`, `misp_export_iocs`, `misp_add_event_report`). Keep
`MISP_ALLOWED_MUTATIONS` empty for the agent.

### Official server tools (README, 2026-12; strictly read-only)
`search_events`, `search_attributes`, `search_objects`, `search_event_index`, `get_event`, `get_attribute`,
`get_object`, `search_tags`, `list_taxonomies`, `get_taxonomy`, `search_galaxies`, `get_galaxy`,
`search_galaxy_clusters`, `search_feeds`.

## Setup

### Claude Code
```bash
pip install misp-mcp==<pinned-version>
claude mcp add misp --env MISP_URL=${MISP_URL} --env MISP_API_KEY=${MISP_API_KEY} -- misp-mcp
```
Or merge `mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "misp": {
      "type": "local",
      "command": ["misp-mcp"],
      "environment": { "MISP_URL": "{env:MISP_URL}", "MISP_API_KEY": "{env:MISP_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.misp]
command = "misp-mcp"
env_vars = ["MISP_URL", "MISP_API_KEY", "MISP_VERIFYCERT"]
```
(`env_vars` forwards variables from the shell; on older Codex versions use an `env = { ... }` table filled by a wrapper.)

## Least privilege
MISP auth keys inherit the **role** of the user they belong to. Create dedicated users:
- **Read (agent default):** a user with the built-in **Read Only** role (or a custom role without `perm_add`,
  `perm_modify`, `perm_publish`), in the SOC organisation. Set the auth key as **read-only** (advanced
  auth keys have a read-only flag; minimum version TODO-verify) and restrict it with **allowed IPs**. Set an expiry.
- **Write (sightings, attributes):** a second user with role **User** (`perm_add`, `perm_modify_org`) and no
  `perm_publish`. Sightings need `perm_sighting`.
- **Publish (tier C if MISP feeds blocklists):** a **Publisher** role key, used only by humans or by an approved
  playbook. Never give the agent `Org Admin` / `Site Admin` / `perm_sync`.
- Distribution levels and sharing groups still apply: the agent only sees what its org may see.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` | R (internal instance) | `search_attributes`, `get_attribute`, `search_objects`; API `POST /attributes/restSearch` | Internal TIP, so not "enrichment to a third party". If you query a **community** MISP you don't control, treat as E |
| `ti.reports` | R | `search_events`, `search_event_index`, `get_event`, galaxy and tag tools; API `POST /events/restSearch`, `GET /events/view/{id}` | Campaign / actor context, ATT&CK clusters |
| (no contract name) false-positive check | R | API `POST /warninglists/checkValue` | Is the IOC a known-good / CDN / top-site value |
| (no contract name) sighting | R* | API `POST /sightings/add` (script `sighting --execute`) | Records "seen in our environment" or false positive |
| (no contract name) add attribute / toggle `to_ids` / publish | C | API `POST /attributes/add/{eventId}`, `PUT /attributes/edit/{attributeId}`, `POST /events/publish/{eventId}` | Tier C because downstream exports (EDR, firewall, DNS) turn `to_ids` IOCs into blocks |
| `edr.add_ioc_block`, `fw.block_indicator` | C | manual | Only when a control consumes MISP feeds |

## Write actions (gate or deny)
The official MCP server has **no** write tools. If you use a community server, deny (or ask for) anything that
creates, edits, publishes, tags, deletes or adds sightings, for example `misp_add_event_report` and any tool
enabled through `MISP_ALLOWED_MUTATIONS`. Deletes (`hard: true`) are tier D.

## Gotchas
- `restSearch` without filters can return the whole database: always set `last`/`timestamp`/`publish_timestamp`,
  `limit` and `page`.
- `to_ids=1` marks IOCs meant for detection. Many attributes are context only (`to_ids=0`): don't block on them.
- Use `enforceWarninglist: true` in searches, or `warninglists/checkValue`, to avoid acting on 8.8.8.8-style values.
- Self-signed certs are common; the script honours `MISP_VERIFYCERT=false` but warn when it is used.
- Large instances: `includeEventTags`/`includeCorrelations` make responses heavy; request them only when needed.
- Times: MISP `timestamp` is epoch seconds; `last` accepts `1d`, `12h`, `30m`.
