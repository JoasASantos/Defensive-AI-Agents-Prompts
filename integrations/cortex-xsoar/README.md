# Cortex XSOAR integration pack

Products covered: **Palo Alto Networks Cortex XSOAR 8** (SaaS and on-prem 8.x): incidents, investigations
(War Room entries), indicators (TIM), playbooks and work plans. Cortex XSOAR 6 is covered only where noted:
its REST API uses different paths and headers.

Backs these capabilities for core skills: `case.*` (incident-response-commander, alert-triage, shift
handover, soc-metrics), `ti.lookup`/`ti.reports` from XSOAR Threat Intel Management, and orchestration of
containment through XSOAR playbooks and integrations (containment-orchestrator).

## MCP servers (checked: 2026-12)

| Name | Type | URL | Transport | Auth | Notes |
|---|---|---|---|---|---|
| Cortex MCP Server (Palo Alto Networks) | official | https://www.paloaltonetworks.com/blog/security-operations/introducing-the-cortex-mcp-server/ | TODO-verify (local deployment) | TODO-verify | Announced for **Cortex XSIAM, XDR and Cloud**. XSOAR is not listed; no public repo or tool list found. Treat as not covering XSOAR until confirmed. |
| CortexSynapse / Cortex-MCP (amshamah419) | community | https://github.com/amshamah419/Cortex-MCP | stdio (`docker run -i`) | XSOAR API key via env | ~2 stars, MIT. Wraps XSOAR + XSIAM APIs; tool names seen in README: `xsoar_execute_playbook`, `xsiam_get_incidents`, `xsiam_create_incident`, `xsiam_start_xql_query`, `xsiam_get_query_results`. Other XSOAR tool names: TODO-verify. Image is built locally (`docker build -t cortexsynapse .`). |
| Generic MCP / MCP integration packs (inside XSOAR) | official (content) | https://cortex-docs.paloaltonetworks.com/mcp-integration-contributor-guide/readme.md | n/a | n/a | Lets XSOAR **consume** other MCP servers. It does not expose XSOAR to your agent. |

> **Community server warning:** review the code, pin a commit (`git checkout <sha>` before `docker build`),
> run with a read-only API key, and keep the container off the internet except to your XSOAR API host.

Discover the actual tool names after connecting: `/mcp` in Claude Code, or a `tools/list` request, then
replace every `TODO-verify` in `capabilities.yaml`.

**Recommended path today:** use the bundled stdlib script `skills/vendors/cortex-xsoar/scripts/cortex_xsoar_api.py`
(read-only by default) or the community MCP server in read-only mode.

## Setup

Environment variables (never commit values):

```
XSOAR_API_URL=https://api-<your-fqdn>          # XSOAR 8: note the "api-" prefix
XSOAR_API_KEY=...                              # read-only key
XSOAR_API_KEY_ID=...                           # key ID (x-xdr-auth-id header)
XSOAR_RESPONSE_API_KEY=... / XSOAR_RESPONSE_API_KEY_ID=...   # separate key for tier C actions
```

### Claude Code

```bash
claude mcp add cortex-xsoar --env XSOAR_API_URL=${XSOAR_API_URL} --env XSOAR_API_KEY=${XSOAR_API_KEY} \
  -- docker run -i --rm -e XSOAR_API_URL -e XSOAR_API_KEY cortexsynapse
```
or merge `integrations/cortex-xsoar/mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "cortex-xsoar": {
      "type": "local",
      "command": ["docker", "run", "-i", "--rm", "-e", "XSOAR_API_URL", "-e", "XSOAR_API_KEY", "cortexsynapse"],
      "environment": { "XSOAR_API_URL": "{env:XSOAR_API_URL}", "XSOAR_API_KEY": "{env:XSOAR_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.cortex-xsoar]
command = "docker"
args = ["run", "-i", "--rm", "-e", "XSOAR_API_URL", "-e", "XSOAR_API_KEY", "cortexsynapse"]
env = { XSOAR_API_URL = "https://api-<your-fqdn>", XSOAR_API_KEY = "${XSOAR_API_KEY}" }
```

Whether the community server also needs the key ID header for XSOAR 8 is `TODO-verify` (its README lists
`XSIAM_API_KEY_ID` only).

## Least privilege

XSOAR 8 API keys inherit a **role** (Settings > Configurations > API Keys). Create:

| Credential | Role | Allows |
|---|---|---|
| Read key (tiers R/E) | Custom role with read-only on Incidents, Indicators, Playbooks (view), Jobs (view) | search/load incidents, read investigations, search indicators, read work plans |
| Response key (tier C) | Custom role with Incidents edit + run playbook tasks + War Room command execution limited to required integrations | create entries, run commands (`!isolate-endpoint`...), complete tasks, update/close incidents |

Prefer **Advanced** keys (nonce + timestamp hash) where your client supports them; the bundled script uses
Standard keys. Rotate keys and set an expiry. Exact permission names per role: `TODO-verify` in your tenant UI.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `case.search` | R | `POST /xsoar/public/v1/incidents/search` | filter.query uses XSOAR search syntax |
| `case.get` | R | `GET /xsoar/public/v1/incident/load/{id}` + `POST /xsoar/public/v1/investigation/{id}` | investigation returns War Room entries |
| `case.create` / `case.update` | R* | `POST /xsoar/public/v1/incident` | upsert; send `id` + `version` to update (optimistic locking) |
| `case.comment` | R* | `POST /xsoar/public/v1/entry/note` or `POST /xsoar/public/v1/entry` | note entry in War Room |
| `ti.lookup` | E | `POST /xsoar/public/v1/indicators/search` | local TIM only; no third-party call unless you run `!enrichIndicators` |
| `ti.reports` | R | `POST /xsoar/public/v1/indicators/search` (type:Report) | TODO-verify report indicator type in your tenant |
| `siem.get_alert` | R | `GET /xsoar/public/v1/incident/load/{id}` | for alerts fetched into XSOAR |
| `notify.send` | R* | War Room entry or integration command (`!send-notification`) | via `entry/execute/sync` |
| `edr.isolate_host`, `idp.disable_user`, `fw.block_indicator`, `email.block_sender` ... | C | `POST /xsoar/public/v1/entry/execute/sync` running an integration command, or a playbook task | the action runs in the **downstream** product |
| `email.purge`, `edr.remediate_host` | D | same, via integration command | always named approver |
| `case.update` (close) | R* | `POST /xsoar/public/v1/incident/close` | needs close reason/notes |

## Tier C/D actions to gate or deny

- `POST /xsoar/public/v1/entry/execute/sync`: executes **any** War Room command (`!xdr-isolate-endpoint`,
  `!ad-disable-account`, `!ews-delete-items`...). This is the main blast-radius surface: deny it for the read key.
- `POST /xsoar/public/v1/inv-playbook/task/execute`, `/task/complete`, `/task/add/{investigationId}`: drive playbooks.
- `POST /xsoar/public/v1/incident/batchDelete`, `/indicators/batchDelete`, `/indicators/whitelist/update`: destructive / exclusion changes (D).
- `POST /xsoar/public/v1/playbook/save/yaml`, `/playbook/clone/{id}`: content changes (engineering, not SOC).
- Community MCP: `xsoar_execute_playbook` (tier C) and any tool whose name contains `create`, `update`,
  `delete`, `execute`, `run`.

## Gotchas

- XSOAR 8 base URL is `https://api-<fqdn>`; on-prem (OPP) needs a DNS record for the `api-` name.
- Headers: `Authorization: <key>` and `x-xdr-auth-id: <key id>`; no `Bearer` prefix.
- `incidents/search`: `size` max 10000 (default 25), response capped at 250 MB, not supported in multi-tenant main accounts.
- `query` in the filter overrides all other filter fields.
- Updates need the current `version` (optimistic locking) or they fail with a conflict.
- XSOAR 6 uses root paths (`/incidents/search`, `/incident/load/{id}`) and `Authorization: <key>` only (TODO-verify for your version).
- Severity is numeric: 0 unknown, 0.5 info, 1 low, 2 medium, 3 high, 4 critical. Status: 0 pending, 1 active, 2 closed, 3 archived.

Docs: https://cortex-docs.paloaltonetworks.com/xsoar-8-api (checked: 2026-12)
