# Securonix integration pack (Unified Defense SIEM / SNYPR)

Status label: **`api`** (no MCP server known as of 2026-12)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Securonix. The operating
skill is `skills/vendors/securonix/SKILL.md`; the REST reference is `skills/vendors/securonix/references/api.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Securonix Unified Defense SIEM (cloud, SNYPR platform) | Spotter search over activity/violation indexes, incident management, watchlists, whitelists |
| Securonix UEBA (in SNYPR) | Risk-scored violations and violators (users, assets, activity accounts) |
| Securonix SOAR | Playbooks for containment (console-driven here: `manual`) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| none known | none-known | Searched web, GitHub (`securonix mcp`), Securonix site (Agentic AI / Agentic Mesh pages describe built-in AI agents, not an MCP server) | n/a | n/a | 2026-12 |

If Securonix publishes an MCP server later, record its URL and copy tool names from its docs; until then the
agent uses the REST API (`scripts/securonix_api.py`) or manual Spotter queries.

## Setup

No MCP server: use the stdlib script (any agent that can run shell commands) or manual queries.

```bash
export SECURONIX_BASE_URL=https://<tenant>.securonix.net/Snypr/ws   # on-prem: https://<host>/Snypr/ws
# Option A (preferred): a pre-generated, short-lived token from a read-only API user
export SECURONIX_TOKEN=...
# Option B: let the script generate a 1-day token from a read-only API user
export SECURONIX_USERNAME=... SECURONIX_PASSWORD=...
python3 skills/vendors/securonix/scripts/securonix_api.py incidents --since 24h --status opened
```

### Claude Code
Nothing to register. Allow the script in `.claude/settings.json` permissions (for example
`Bash(python3 skills/vendors/securonix/scripts/securonix_api.py:*)`) and keep the env vars in your shell.

### OpenCode (`opencode.json`)
No `mcp` block needed. Allow the script through the `bash` permission for that path.

### Codex (`~/.codex/config.toml`)
No `[mcp_servers]` entry. Export the env vars before starting Codex; pass them through with
`shell_environment_policy` if your config filters the environment.

## Least privilege

| Use | Credential | Permissions |
|---|---|---|
| Tier R (Spotter search, incidents read, watchlist read) | Dedicated API user, read-only role (role names per tenant, `TODO-verify`) | Spotter/search, incident view; enable "Show Incidents To All Users" or add the user to the incident workflows it must read |
| Tier R* (incident comments, status actions) | Analyst API user, separate from the read user | Incident management actions |
| Tier C (add to whitelist, add to watchlist used for blocking or suppression, SOAR playbooks) | Separate response user; never the read user | Watchlist/whitelist management, SOAR |

- Generate tokens with the shortest practical `validity` (the token header is in days; the script uses 1).
- The token is sent in a header named `token`; treat it like a password.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | api `GET /spotter/index/search` (`index=activity`) | Spotter syntax; `eventtime_from/_to` in `MM/dd/yyyy HH:mm:ss` |
| `siem.get_alert` | R | api `GET /incident/get?type=metaInfo&incidentId=` and violations via `index=violation` | Incidents group violations by violator |
| `siem.update_alert` | R* | api `POST /incident/actions` (`actionName=comment` or workflow action) | Check allowed actions first: `type=actions` |
| `siem.list_rules` | R | manual (Policy/Content console) | REST path `TODO-verify` |
| `siem.deploy_rule` | C | manual | |
| `case.search` / `case.get` | R | api `GET /incident/get?type=list` / `type=metaInfo` | |
| `case.comment` / `case.update` | R* | api `POST /incident/actions` | |
| `asset.lookup`, `user.lookup` | R | api Spotter `index=asset`, `index=users` (index names `TODO-verify` per tenant) | |
| `idp.signin_logs` | R | Spotter on the IdP / AD resource groups | |
| `edr.search_telemetry`, `fw.traffic_logs`, `proxy.logs`, `dns.logs`, `cloud.audit_logs` | R | Spotter `index=activity AND rg_functionality = "<type>"` | Securonix is not the sensor |
| `ti.lookup` | E | manual (TPI index / other packs) | |
| Watchlist read | R | api `GET /incident/listWatchlist`, `GET /incident/checkIfWatchlisted` | |
| Add entity to watchlist / whitelist | C | api `POST /incident/addToWatchlist`, `POST /incident/addToWhitelist` | Whitelisting suppresses detections: always approval |
| Containment (`edr.*`, `idp.*`, `fw.*`) | C | manual (Securonix SOAR playbook or the sensor's pack) | |

## Tier C/D actions (no MCP server; API endpoints to gate)
- `POST /incident/addToWhitelist`, `POST /incident/createGlobalWhitelist`, `GET /incident/removeFromWhitelist`
  (yes, a GET that changes state): suppression changes → tier C, approval and expiry required.
- `POST /incident/addToWatchlist`, `POST /incident/createWatchlist`: tier C when the watchlist feeds blocking or
  risk boosting.
- `POST /incident/actions` with closing/claiming workflow actions: R*, but closure needs analyst confirmation.
The bundled script implements none of these.

## Gotchas
- **Base path:** cloud tenants use `https://<tenant>.securonix.net/Snypr/ws/`; on-prem hosts vary.
- **Date formats differ by endpoint:** Spotter uses `MM/dd/yyyy HH:mm:ss` (`eventtime_from`, `eventtime_to`,
  `generationtime_from`, `generationtime_to`); incident list uses epoch milliseconds (`from`, `to`).
- **Incident list** needs `Accept: application/vnd.snypr.app-v6.0+json` (used by the Cortex XSOAR integration)
  and `rangeType` = `opened`, `updated` or `closed`.
- **Spotter paging:** results return `queryId`; pass it back to get the next page. Large `max` values time out.
- Rate limits are not published publicly (`TODO-verify`); the script backs off on HTTP 429 and 5xx.
- The official REST reference is in the Securonix documentation portal; most paths here were confirmed from
  Securonix's public GitHub documentation (token) and the vendor-maintained Cortex XSOAR integration source.
  Check them against your release (6.x vs Unified Defense) before automating.
- Newer tenants may expose an asynchronous Spotter API (submit, poll, page, cancel) described in third-party API
  catalogs: `TODO-verify`.

Sources (checked 2026-12): https://documentation-securonix.github.io/doc/docs/example/Web-Services/REST_api/ ;
https://github.com/demisto/content/blob/master/Packs/Securonix/Integrations/Securonix/Securonix.py ;
https://docs.swimlane.com/connectors/securonix-snypr
