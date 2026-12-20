# Elastic Security integration pack

Status label: **`mcp-official`** (Elastic Agent Builder MCP endpoint in Kibana)

## Products covered
- **Elastic Security SIEM**: detection engine (rules, alerts), Timelines, Cases, entity analytics.
- **Elastic Defend** (endpoint EDR/EPP, installed through Fleet/Elastic Agent): response actions (isolate,
  release, kill/suspend process, running processes, get-file, execute, scan, upload) and endpoint artifacts
  (blocklist, trusted apps, event filters).
- **Elasticsearch query APIs**: ES|QL (`POST /_query`), EQL (`POST /<index>/_eql/search`), Query DSL `_search`.
- Elastic Cloud Hosted, Serverless Security projects and self-managed 8.x/9.x.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Elastic Agent Builder MCP server (built into Kibana) | official | https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/mcp-server | Streamable HTTP at `{KIBANA_URL}/api/agent_builder/mcp` (or `/s/{SPACE_ID}/api/agent_builder/mcp`) | `Authorization: ApiKey …` (Stack and Serverless); OAuth 2.1 (Serverless only) | 2026-12 |
| `elastic/mcp-server-elasticsearch` | official, **deprecated** (critical security fixes only; superseded by Agent Builder) | https://github.com/elastic/mcp-server-elasticsearch | stdio or streamable HTTP (`/mcp`, port 8080); image `docker.elastic.co/mcp/elasticsearch` | `ES_API_KEY` or `ES_USERNAME`/`ES_PASSWORD` | 2026-12 |

Availability of the Agent Builder MCP endpoint: Serverless GA; Elastic Stack preview in 9.2, GA from 9.3.
Clusters on 8.x have no Agent Builder: use the deprecated `mcp-server-elasticsearch` (read-only: `list_indices`,
`get_mappings`, `search`, `esql`, `get_shards`) or the API script in `skills/vendors/elastic-security/scripts/`.

### Tool names (copied from Elastic's built-in tools reference)
Source: https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/tools/builtin-tools-reference

Agent Builder tool IDs are exposed over MCP with their IDs (`platform.core.execute_esql` and so on). How your MCP
client names them (for example Claude Code shows `mcp__<server>__<tool>`; dots may be rewritten by the client) is
**TODO-verify**: run `/mcp` in Claude Code or a `tools/list` request and adjust `capabilities.yaml`.

Relevant read tools: `platform.core.search`, `platform.core.execute_esql`, `platform.core.generate_esql`,
`platform.core.get_document_by_id`, `platform.core.get_index_mapping`, `platform.core.index_explorer`,
`platform.core.list_indices`, `platform.core.integration_knowledge`, `security.alerts`,
`security.security_labs_search`, `security.get_entity`, `security.search_entities`,
`security.entity_relationship_history`, `security.list_leads`, `platform.core.cases.get_attachments` (Serverless/9.6).

Not available over MCP (per Elastic): `platform.core.create_visualization`, `platform.core.create_discover_session`,
`platform.core.execute_connector_sub_action`, `platform.core.cases`, `platform.core.cases.manage`,
`platform.core.cases.manage_attachments`, `platform.core.cases.observables`. In 9.2–9.5 no tools were excluded.
Cases therefore go through the Kibana Cases API (script or `execute_api`).

Custom tools you create in Agent Builder (ES|QL tools, index-search tools, Workflow tools) are also exposed. A
good pattern is to publish **parameterized ES|QL tools** for your hunts (for example `soc.host_process_tree`)
so the agent calls a reviewed query instead of writing free-form queries.

## Setup

Create the API key first (see Least privilege). Then set `KIBANA_URL` and `ELASTIC_MCP_API_KEY` in the environment.

### Claude Code
```bash
claude mcp add --transport http elastic-security "${KIBANA_URL}/api/agent_builder/mcp" \
  --header "Authorization: ApiKey ${ELASTIC_MCP_API_KEY}"
```
Or copy `mcp.json` (uses `mcp-remote`, as in Elastic's docs) into your project `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "elastic-security": {
      "type": "remote",
      "url": "{env:KIBANA_URL}/api/agent_builder/mcp",
      "headers": { "Authorization": "ApiKey {env:ELASTIC_MCP_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.elastic-security]
command = "npx"
args = ["-y", "mcp-remote", "https://KIBANA_HOST/api/agent_builder/mcp", "--header", "Authorization:${AUTH_HEADER}"]
env = { AUTH_HEADER = "ApiKey REPLACE_WITH_ENV_VALUE" }
```
Codex does not expand `${VAR}` inside `env` values in all versions (TODO-verify for your version); prefer a
wrapper script that exports `AUTH_HEADER` from your secret store, and never commit the key.

### Deprecated server (8.x clusters only)
```bash
docker run -i --rm -e ES_URL -e ES_API_KEY docker.elastic.co/mcp/elasticsearch stdio
```
Community warning does not apply (Elastic-published), but it is deprecated: pin the image digest.

## Least privilege

Keep **three** separate credentials:

1. **MCP / read key** (Agent Builder). From Elastic's docs, `feature_agentBuilder.read` is mandatory (403 without it):
```json
POST /_security/api_key
{
  "name": "soc-agent-mcp-read",
  "expiration": "30d",
  "role_descriptors": {
    "mcp-read": {
      "cluster": ["monitor_inference"],
      "indices": [{ "names": ["logs-*", ".alerts-security.alerts-*", "metrics-endpoint.*"],
                    "privileges": ["read", "view_index_metadata"] }],
      "applications": [{ "application": "kibana-.kibana",
                         "privileges": ["feature_agentBuilder.read", "feature_actions.read"],
                         "resources": ["space:default"] }]
    }
  }
}
```
2. **Triage key** (alert status, tags, assignees, cases): Kibana Security feature `read` plus Cases `all`, and
   index `write`/`maintenance` on `.alerts-security.alerts-<space>` (TODO-verify exact feature privilege names
   for your version in *Stack Management → Roles*).
3. **Response key** (tier C/D), used only behind approval: Security sub-feature privileges for *Host Isolation*,
   *Process Operations*, *File Operations*, *Execute Operations* and *Blocklist*. Never give this key to the MCP server.

Response actions other than isolation need an Enterprise license on Stack; isolation needs Platinum (TODO-verify
for your subscription).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `platform.core.execute_esql` / API `POST /_query` | Dialect `esql`; EQL via `POST /<index>/_eql/search` |
| `siem.get_alert` | R | `security.alerts` / API `POST /api/detection_engine/signals/search` | Alert index `.alerts-security.alerts-<space>` |
| `siem.update_alert` | R* | API `POST /api/detection_engine/signals/status`, `/signals/tags`, `/signals/assignees` | Not exposed by MCP |
| `siem.list_rules` | R | API `GET /api/detection_engine/rules/_find` | |
| `siem.deploy_rule` | C | `security.create_detection_rule` (ES\|QL rules, 9.4+) / API `POST`/`PATCH /api/detection_engine/rules` | Gate; preview first with `POST /api/detection_engine/rules/preview` |
| `edr.get_alert` | R | `security.alerts` | Elastic Defend alerts are Security alerts |
| `edr.process_tree` | R | `platform.core.execute_esql` on `logs-endpoint.events.process-*` | Rebuild from `process.entity_id` / `process.parent.entity_id` |
| `edr.search_telemetry` | R | `platform.core.execute_esql` / `platform.core.search` | `logs-endpoint.events.*` |
| `edr.host_info` | R | API `GET /api/endpoint/metadata`, `GET /api/endpoint/metadata/{id}` | Also `security.get_entity` |
| `edr.file_prevalence` | R | `platform.core.execute_esql` | `COUNT_DISTINCT(host.id)` by `process.hash.sha256` |
| `edr.collect_artifacts` | R | API `POST /api/endpoint/action/get_file`, `/running_procs` | Treated as R but needs response key; ask first |
| `edr.isolate_host` / `edr.release_host` | C | API `POST /api/endpoint/action/isolate` / `/unisolate` | Not exposed by Agent Builder MCP |
| `edr.kill_process` | C | API `POST /api/endpoint/action/kill_process` (`suspend_process` also available) | |
| `edr.quarantine_file` | C | manual / Defend policy (malware protection = prevent) | No direct quarantine-by-path API confirmed (TODO-verify) |
| `edr.add_ioc_block` | C | API `POST /api/endpoint_list/items` or `POST /api/exception_lists/items` with `list_id: endpoint_blocklists` | Hash blocklist only; per-version path differences |
| `edr.remediate_host` | D | API `POST /api/endpoint/action/execute` | Runs a shell command on the host: always approver + justification |
| `case.search` / `case.get` | R | API `GET /api/cases/_find`, `GET /api/cases/{caseId}` | Cases tools are excluded from MCP |
| `case.create` / `case.update` / `case.comment` | R* | API `POST /api/cases`, `PATCH /api/cases`, `POST /api/cases/{caseId}/comments` | |
| `asset.lookup` | R | `security.get_entity`, `security.search_entities` (asset criticality) | Entity store required |
| `ti.reports` | R | `security.security_labs_search` | Elastic Security Labs content |

## Tier C/D actions exposed by the MCP server (gate or deny)
Agent Builder does not expose Defend response actions as named tools, but these can change state:
- `security.create_detection_rule` (C), `security.set_asset_criticality` (C-ish, changes risk scoring),
  watchlist mutations (`security.create_watchlist`, `security.update_watchlist`, `security.delete_watchlist`,
  `security.add_entities_to_watchlist`, `security.remove_entities_from_watchlist`), `security.link_entities`,
  `security.unlink_entities`, `security.set_resolution_rules`, `security.dismiss_lead`.
- `security.siem_migration.install_migration_rules`, `…delete_rule_migration` (D).
- `platform.streams.update_stream`, `platform.streams.delete_stream` (D), `platform.streams.create_partition`.
- `platform.core.execute_workflow`, `platform.workflows.workflow_execute_step` (whatever the workflow does: treat as C/D).
- HTTP API tool `execute_api` (9.6+/Serverless): can call **any** Elasticsearch/Kibana API, including
  `/api/endpoint/action/isolate`. It asks for confirmation before changes unless auto-approved. **Do not
  auto-approve it**; prefer an API key without response privileges so it cannot succeed.

Deny these in the client (`permissions.deny` in Claude Code) unless a playbook needs them.

## Gotchas
- **Spaces:** alerts, rules, cases and the MCP endpoint are per Kibana space. Use `/s/<space>/…` paths; in 9.2 the
  "Copy MCP Server URL" button omitted the space ID.
- **`kbn-xsrf` header:** send `kbn-xsrf: true` on Kibana POST/PUT/PATCH/DELETE requests.
- **Frozen tier:** from 9.4, `execute_esql`/`search` exclude frozen data by default; long hunts may silently miss
  old data. State the effective window in reports.
- **ES|QL limits:** default result cap (1,000 rows unless `LIMIT` is set, max 10,000 per query, TODO-verify for
  your version). Aggregate first, then drill down.
- **Response action limits:** `endpoint_ids` max 250 per isolate request; `agent_type` can target third-party
  EDRs (`sentinel_one`, `crowdstrike`, `microsoft_defender_endpoint`) when those connectors are configured.
- **Actions are asynchronous:** poll `GET /api/endpoint/action/{action_id}` or `GET /api/endpoint/action_status`.
- **Retention:** set by ILM/data stream lifecycle per index; Endpoint data defaults vary by integration.
- Serverless and Cloud Hosted base URLs differ per deployment (`https://<deployment>.kb.<region>.<csp>.elastic-cloud.com`).
- No documented Kibana API rate limits; heavy ES|QL can hit circuit breakers (HTTP 429/`circuit_breaking_exception`).
