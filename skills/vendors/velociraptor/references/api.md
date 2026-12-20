# Velociraptor API reference (for agents)

Checked: 2026-12. Sources:
- Server API: https://docs.velociraptor.app/docs/server_automation/server_api/
- Server VQL reference: https://docs.velociraptor.app/vql_reference/server/
- `collect_client`: https://docs.velociraptor.app/vql_reference/server/collect_client/
- `clients`: https://docs.velociraptor.app/vql_reference/server/clients/
- Quarantine artifacts: https://docs.velociraptor.app/artifact_references/pages/windows.remediation.quarantine/ ,
  https://docs.velociraptor.app/artifact_references/pages/linux.remediation.quarantine

## Model
Velociraptor exposes **one gRPC API** whose main call runs **VQL on the server**. Every "endpoint" below is
a server-side VQL plugin or function. The GUI's REST API exists but the project says it is internal and not
stable, so it is not documented here.

Ways to call it:
1. `velociraptor --api_config api.config.yaml query "<VQL>" --format jsonl` (what the bundled script uses)
2. `pyvelociraptor` (pip package, gRPC)
3. An MCP server (see `integrations/velociraptor/README.md`)

## Auth
- Mutual TLS. `api.config.yaml` holds the CA, a client certificate and its private key, and the API address.
- Create: `velociraptor --config server.config.yaml config api_client --name <name> --role <roles> api.config.yaml`
- Change roles: `velociraptor --config server.config.yaml acl grant <name> --role reader,api` (replaces roles; restart after CLI changes)
- Default bind: `127.0.0.1:8001` (`API.bind_address`, `API.bind_port`).

| Purpose | Roles |
|---|---|
| Read (clients, flows, hunts, results) | `reader`, `api` |
| Collect artifacts on clients | `investigator`, `api` (permission `COLLECT_CLIENT`) |
| Response (quarantine) | `investigator`, `api`: separate config file |
| Server artifacts | `COLLECT_SERVER` (administrator-level). Do not grant to agents |

## Read operations

| Use case | VQL | Notes |
|---|---|---|
| Search hosts | `SELECT * FROM clients(search='host:WS-01*')` | Prefixes documented: `host:`, `label:` |
| Get one host | `SELECT * FROM clients(client_id='C.xxxx')` or `client_info(client_id='C.xxxx')` | `os_info`, `last_seen_at` (epoch µs), `labels`, `last_ip` |
| Collections on a host | `SELECT * FROM flows(client_id='C.xxxx')` | `session_id` = flow ID (`F.xxxx`) |
| Flow details | `get_flow(client_id=..., flow_id=...)` | |
| Results of a collection | `SELECT * FROM source(client_id='C.xxxx', flow_id='F.xxxx', artifact='Windows.System.Pslist')` | Use `/SourceName` suffix for multi-source artifacts |
| List hunts | `SELECT * FROM hunts()` | |
| Hunt results | `SELECT * FROM hunt_results(hunt_id='H.xxxx', artifact='...')` | Large: always `LIMIT` |
| Artifact catalog | `SELECT name, type FROM artifact_definitions()` | |
| Client event monitoring logs | `monitoring(...)` | TODO-verify args |
| Timelines | `timeline(...)` | TODO-verify args |

## Response operations (state-changing)

| Action | Tier | VQL | Rollback |
|---|---|---|---|
| Collect an artifact (runs VQL on endpoint) | R (approval for fleet scope) | `collect_client(client_id='C.x', artifacts='Windows.KapeFiles.Targets', env=dict(...))` | `cancel_flow(client_id=..., flow_id=...)` |
| Fleet hunt | R, gate on scope | `hunt(artifacts=..., description=..., expires=...)` (TODO-verify full arg list) | `hunt_update(...)` to stop (TODO-verify args) |
| Network quarantine Windows | C | `collect_client(client_id='C.x', artifacts='Windows.Remediation.Quarantine')` (IPsec; params `PolicyName`, `RuleLookupTable`, `MessageBox`, `RemovePolicy`, `VelociraptorURL`) | same artifact with `RemovePolicy='Y'` |
| Network quarantine Linux | C | `collect_client(client_id='C.x', artifacts='Linux.Remediation.Quarantine')` (nftables, needs `nft`) | same artifact with `RemovePolicy='Y'` |
| macOS quarantine | C | TODO-verify (no built-in artifact confirmed) | - |
| Kill process | C | TODO-verify (no built-in artifact confirmed; mgreen27 MCP exposes `kill_process`) | not reversible |
| Label a client | R* | `label(client_id=..., labels=[...], op='set')` (TODO-verify `op` values) | remove label |
| Delete a client | D | `client_delete(...)` | **not reversible: never automate** |

## Pagination and limits
- gRPC streams rows; there are no pages. Use `LIMIT` and filter in `WHERE`.
- `collect_client` resource controls: `timeout` (default 10 min), `cpu_limit`, `iops_limit`, `ops_per_sec`, `max_rows`, `max_bytes`.
- No HTTP 429. Retry only on connection errors (the script backs off 2 s, 4 s).

## Examples (env-var placeholders only)
```bash
export VELOCIRAPTOR_API_CONFIG=/secure/api-read.config.yaml
velociraptor --api_config "$VELOCIRAPTOR_API_CONFIG" query "SELECT client_id, os_info.fqdn FROM clients(search='host:WS-0142')" --format jsonl
velociraptor --api_config "$VELOCIRAPTOR_API_CONFIG" query "SELECT * FROM source(client_id='C.0123456789abcdef', flow_id='F.ABC123', artifact='Windows.System.Pslist') LIMIT 200" --format jsonl
```

## Bundled script
`scripts/velociraptor_api.py` (standard library only; wraps the binary). Read subcommands: `clients`, `client`,
`flows`, `flow-results`, `hunts`, `hunt-results`, `artifacts`, `query` (refuses state-changing VQL).
Gated: `collect`, `quarantine` (dry-run unless `--execute --confirm <client_id>`).
