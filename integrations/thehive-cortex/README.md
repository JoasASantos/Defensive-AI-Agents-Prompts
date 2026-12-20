# TheHive + Cortex integration pack

Products covered: **StrangeBee TheHive 5.x / 6.x** (cases, alerts, observables, tasks, task logs, TTPs) and
**Cortex** (analyzers for enrichment, responders for actions), used either through TheHive's Cortex connector
or Cortex's own API.

Backs: `case.*` (alert-triage, incident-response-commander, shift handover, metrics), `ti.lookup` /
`sandbox.submit` through Cortex analyzers, and tier C actions through Cortex responders (containment-orchestrator).

## MCP servers (checked: 2026-12)

| Name | Type | URL | Transport | Auth | Notes |
|---|---|---|---|---|---|
| TheHiveMCP (StrangeBee) | official | https://github.com/StrangeBeeCorp/TheHiveMCP | stdio; HTTP (+SSE) with `--transport http` | TheHive API key (`THEHIVE_API_KEY` for stdio; per-request `Authorization: Bearer` or `X-TheHive-Api-Key` header over HTTP) | Go, Apache-2.0, GA per StrangeBee blog. Tools: `search-entities`, `manage-entities`, `execute-automation`, `get-resource`. `PERMISSIONS_CONFIG=read_only` (default) / `admin` / path to YAML. |
| thehive-mcp (solomonneas) | community | https://github.com/solomonneas/thehive-mcp | TODO-verify | TODO-verify | not reviewed; prefer the official server |
| mcp-server-thehive (gbrigandi) | community | https://github.com/gbrigandi/mcp-server-thehive | TODO-verify | TODO-verify | Rust; not reviewed |

No standalone Cortex MCP server confirmed; the official TheHiveMCP runs Cortex analyzers/responders via
`execute-automation`. Product page: https://strangebee.com/thehive-mcp-server/

> Community servers: review code, pin a commit, least privilege. Official server: still pin a release version.

## Setup

```
THEHIVE_URL=https://thehive.example.org
THEHIVE_API_KEY=...                  # user with Read-Only profile for R/E
THEHIVE_ORGANISATION=...             # optional
PERMISSIONS_CONFIG=read_only         # official MCP server
THEHIVE_RESPONSE_API_KEY=...         # separate analyst user for approved responders (script only)
CORTEX_URL=https://cortex.example.org:9001  CORTEX_API_KEY=...   # optional direct Cortex reads
```

### Claude Code (stdio binary from the releases page)

```bash
claude mcp add thehive --env THEHIVE_URL=${THEHIVE_URL} --env THEHIVE_API_KEY=${THEHIVE_API_KEY} \
  --env PERMISSIONS_CONFIG=read_only -- /usr/local/bin/thehivemcp
```
Docker alternative (HTTP, behind an authenticating TLS reverse proxy only):
`docker run -d -p 8082:8082 -e THEHIVE_URL -e MCP_BIND_HOST=0.0.0.0 -e MCP_PORT=8082 -e PERMISSIONS_CONFIG=read_only ghcr.io/strangebeecorp/thehivemcp/thehivemcp:<version> --transport http`
then `claude mcp add --transport http thehive https://<proxy>/mcp --header "Authorization: Bearer ${THEHIVE_API_KEY}"`
(the HTTP path `/mcp` is TODO-verify; check the README for the exact route).

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "thehive": {
      "type": "local",
      "command": ["/usr/local/bin/thehivemcp"],
      "environment": { "THEHIVE_URL": "{env:THEHIVE_URL}", "THEHIVE_API_KEY": "{env:THEHIVE_API_KEY}", "PERMISSIONS_CONFIG": "read_only" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.thehive]
command = "/usr/local/bin/thehivemcp"
env = { THEHIVE_URL = "https://thehive.example.org", THEHIVE_API_KEY = "${THEHIVE_API_KEY}", PERMISSIONS_CONFIG = "read_only" }
```

## Least privilege

| Credential | TheHive profile / permissions | Use |
|---|---|---|
| Read (R) | **Read-Only** profile in the organisation | search/list cases, alerts, observables, tasks |
| Enrich (E) | custom profile with `manageAnalyse` only | run Cortex analyzers (sends observable data to analyzers, some of them third-party) |
| Case write (R*) | custom profile with `manageCase`, `manageAlert`, `manageTask`, `manageComment`, `manageObservable` | update status, comments, tasks, promote alerts |
| Response (C) | separate user with `manageAction` | run Cortex responders |
| Cortex | Cortex user with role `read` for reports; `analyze` to run jobs (TODO-verify role names in your Cortex version) | direct Cortex API |

MCP server: keep `PERMISSIONS_CONFIG=read_only`; build a YAML permissions file if you want to allow only
specific `manage-entities` operations. Never run `admin` outside test.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `case.search` | R | `search-entities` / `POST /api/v1/query` (`listCase`) | filter, sort, page |
| `case.get` | R | `search-entities` or `get-resource` / `GET /api/v1/case/{idOrName}` + query `getCase`→`observables`,`tasks` | |
| `siem.get_alert` | R | `search-entities` / `GET /api/v1/alert/{alertId}` | alerts from SIEM/EDR feeders |
| `case.create`, `case.update`, `case.comment` | R* | `manage-entities` / `POST /api/v1/case`, `PATCH /api/v1/case/{id}`, `POST /api/v1/case/{caseId}/comment`, `POST /api/v1/alert/{alertId}/case` | needs non-read_only permissions |
| `ti.lookup` | E | `execute-automation` / `POST /api/v1/connector/cortex/job` | via Cortex analyzers (VirusTotal, AbuseIPDB, MISP...) |
| `sandbox.submit` | E | same, file analyzers | ask first for non-public files |
| `ti.reports` | R | `GET /api/v1/connector/cortex/job/{jobId}` (report) | |
| `fw.block_indicator`, `idp.disable_user`, `edr.isolate_host`, `email.block_sender`, `notify.send` | C (notify R*) | `execute-automation` / `POST /api/v1/connector/cortex/action` | depends on installed responders |

## Tier C/D actions to gate or deny

- MCP: `manage-entities` (create/update/delete cases, alerts, observables), `execute-automation`
  (runs analyzers = E, **responders = C**). Both blocked by `read_only`.
- API: `POST /api/v1/connector/cortex/action` (responder, C), `DELETE /api/v1/case/{id}`,
  `DELETE /api/v1/alert/{alertId}`, `POST /api/v1/alert/delete/_bulk`, `DELETE /api/v1/observable/{id}` (D),
  `POST /api/v1/case/_merge/{ids}` (hard to undo).
- Cortex: `POST /api/analyzer/{id}/run` (E), `DELETE /api/job/{id}`.

## Gotchas

- API key auth: `Authorization: Bearer <key>`; add `X-Organisation` when the user belongs to several orgs.
- Query API pages with `{"_name":"page","from":0,"to":N}`; ask `extraData:["total"]` or read the `X-Total` header for counts.
- IDs look like `~123456`; case **numbers** are also accepted by `getCase`/`GET /case/{idOrName}`.
- Cortex jobs are async: poll `GET /api/job/{id}/waitreport?atMost=1minute` (Cortex) or the connector job.
- Some analyzers query third parties: check each analyzer's TLP/PAP setting before sending internal data.
- No built-in rate-limit spec; StrangeBee recommends rate limiting at the reverse proxy.
- TheHive MCP over HTTP does not authenticate callers itself: always put it behind an authenticating TLS proxy.

Docs: https://docs.strangebee.com/thehive/api-docs/ , https://docs.strangebee.com/cortex/api/api-guide/ (checked: 2026-12)
