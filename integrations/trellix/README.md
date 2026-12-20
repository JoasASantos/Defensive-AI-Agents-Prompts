# Trellix integration pack (EDR, Helix / XDR, ePO)

Status label: **`mcp-community`** (no official Trellix MCP server found; two small community servers, not mapped by default)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to the Trellix platform. The operating
skill is `skills/vendors/trellix/SKILL.md`; API details are in `skills/vendors/trellix/references/api.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Trellix EDR (cloud, formerly MVISION EDR) | Threats, detections, affected hosts, alerts, real-time search (RTS), historical search, investigations, remediation (stop process, remove file, quarantine host) |
| Trellix Helix / Trellix XDR (formerly FireEye Helix) | SIEM alerts, MQL search over events, lists, rules, cases |
| Trellix ePolicy Orchestrator (ePO SaaS, formerly MVISION ePO) | Device inventory, threat events (ENS etc.), groups, tags |
| Trellix ePO on-prem | Web API (`/remote/<command>`): system find, queries, tags, client tasks |
| Trellix Endpoint Security HX (on-prem, formerly FireEye HX) | Hosts, alerts, containment, acquisitions (community MCP only) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Official Trellix MCP server | none-known | Searched GitHub (`trellix-enterprise` org), Trellix docs and the web | — | — | 2026-12 |
| `mcp-helix` (diogovdcpa) | community | https://github.com/diogovdcpa/mcp-helix | stdio (FastMCP) | Trellix IAM client credentials (`TRELLIX_CLIENT_ID`, `TRELLIX_CLIENT_SECRET`, `TRELLIX_API_KEY`, `TRELLIX_TOKEN_ENDPOINT`, `API_BASE_URL`) | 2026-12 (0 stars, last push 2026-03, commit 6b4c3fe) |
| `FireEye-HX-On-Prem-MCP-Server` (bry4nsec) | community | https://github.com/bry4nsec/FireEye-HX-On-Prem-MCP-Server | stdio (FastMCP `mcp.run()`) | HX API user (`HX_HOST`, `HX_USER`, `HX_PASS`) | 2026-12 (0 stars, last push 2026-03, MIT) |

No MCP server was found for Trellix EDR (cloud) or ePO. Use the API script (`skills/vendors/trellix/scripts/trellix_api.py`).

Community-server warnings (both are single-maintainer, zero-star projects):
- **Review the code, pin a commit, run with least privilege.** They are listed in `mcp.json` only as optional entries and
  are **not** mapped in `capabilities.yaml`.
- `mcp-helix`: every tool accepts `client_id`, `client_secret`, `api_key` and `token_endpoint` as **tool arguments**
  (overriding the environment). Never pass secrets through tool arguments (they land in transcripts). The default
  token scope is `xdr.alr.r`. It also exposes `helix_request`, a generic request tool that can call any Helix
  endpoint with any method: deny it.
- HX server: `manage_containment`, `create_file_acquisition`, `trigger_triage` and `update_static_host_set` change state.

Tool names below were copied from the servers' source (`src/mcp_helix/server.py`, `src/mcp_helix/generated_tools.py`;
`server.py` of the HX server). Confirm with `/mcp` in Claude Code or a `tools/list` call after pinning.

## Setup

Trellix cloud APIs (EDR, ePO SaaS, and Helix through Trellix IAM) use OAuth2 client credentials from Trellix IAM plus an
**API key** sent as `x-api-key`. Create them in the Trellix Developer Portal (**Self Service → API Access
Management**, https://developer.manage.trellix.com/) or IAM **Client Credentials**; Trellix may need to approve them.

```bash
export TRELLIX_CLIENT_ID=...        # read client
export TRELLIX_CLIENT_SECRET=...
export TRELLIX_API_KEY=...
export TRELLIX_IAM_URL=https://iam.cloud.trellix.com/iam/v1.0/token
export TRELLIX_API_BASE=https://api.manage.trellix.com    # gateway URL from your onboarding email
# Helix via mcp-helix (IAM OAuth): API root without /helix/id/...; mcp-helix default https://xdr.trellix.com (TODO-verify)
export HELIX_API_BASE_URL=https://xdr.trellix.com
# Helix (legacy API key path, used by the script)
export HELIX_BASE_URL=https://apps.fireeye.com/helix/id/<helix_id>   # TODO-verify host for your region
export HELIX_API_KEY=...
```

### Claude Code (community Helix server, optional)

```bash
git clone https://github.com/diogovdcpa/mcp-helix && cd mcp-helix && git checkout 6b4c3fe   # pin after review
uv venv && uv pip install -e .
claude mcp add trellix-helix -s project \
  -e TRELLIX_CLIENT_ID='${TRELLIX_CLIENT_ID}' -e TRELLIX_CLIENT_SECRET='${TRELLIX_CLIENT_SECRET}' \
  -e TRELLIX_API_KEY='${TRELLIX_API_KEY}' -e TRELLIX_TOKEN_ENDPOINT='${TRELLIX_IAM_URL}' \
  -e API_BASE_URL='${HELIX_API_BASE_URL}' -- /path/to/mcp-helix/.venv/bin/mcp-helix
```

Then deny the write and generic tools in `.claude/settings.json` (`permissions.deny`), for example
`mcp__trellix-helix__helix_request`, `mcp__trellix-helix__create_case`, `mcp__trellix-helix__suppress_alerts`.
Or copy `mcp.json` from this folder into `.mcp.json`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "trellix-helix": {
      "type": "local",
      "command": ["/path/to/mcp-helix/.venv/bin/mcp-helix"],
      "environment": {
        "TRELLIX_CLIENT_ID": "{env:TRELLIX_CLIENT_ID}",
        "TRELLIX_CLIENT_SECRET": "{env:TRELLIX_CLIENT_SECRET}",
        "TRELLIX_API_KEY": "{env:TRELLIX_API_KEY}",
        "TRELLIX_TOKEN_ENDPOINT": "{env:TRELLIX_IAM_URL}",
        "API_BASE_URL": "{env:HELIX_API_BASE_URL}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.trellix-helix]
command = "/path/to/mcp-helix/.venv/bin/mcp-helix"
env_vars = ["TRELLIX_CLIENT_ID", "TRELLIX_CLIENT_SECRET", "TRELLIX_API_KEY", "TRELLIX_TOKEN_ENDPOINT", "API_BASE_URL"]
```

The HX on-prem server is configured the same way (`command` = the venv's `python`, `args` = `["/path/to/server.py"]`,
env `HX_HOST`, `HX_USER`, `HX_PASS`); see `mcp.json`.

## Least privilege

Use **two IAM clients** (read and response) and, for ePO on-prem, two ePO users.

**Read client (tiers R/E)** — scopes seen in Trellix's own sample scripts (github.com/trellix-enterprise):
`soc.hts.r` (historical search read), `soc.rts.r` (real-time search read), `soc.act.tg` (threats/alerts), `soc.qry.pr`;
`soc.hts.c` and `soc.rts.c` are needed to **create** searches (search jobs are read-only on endpoints, but RTS runs on
every online host). ePO SaaS: `epo.device.r`, `epo.evt.r`, `epo.tags.r`, `epo.taggroup.r` (Developer Portal: Devices,
Events, Groups `GET`). Helix: `xdr.alr.r` (alerts read, per mcp-helix; other Helix scopes `TODO-verify`).
Exact scope semantics are not public in a form we could confirm: `TODO-verify` in your Developer Portal.

**Response client (tier C/D)** — separate credentials, approval required: `mi.user.investigate` (investigations,
used by remediation samples) plus the EDR scopes above for remediation, `epo.device.w`, `epo.tags.w`
(tag assignment, which can drive policy), Helix write scopes (`TODO-verify`).

**ePO on-prem:** a dedicated ePO user with permission sets limited to *Systems: view*, *Queries and Reports: use public
groups*; a second user with *Systems: tag/wake up*, *Client tasks: run* only for approved response.
**HX on-prem:** an `api_analyst` role user for read; `api_admin` only on a gated response server (`TODO-verify` role names).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | API `GET /edr/v2/threats`, `/edr/v2/threats/{id}`, `/edr/v2/alerts`; HX MCP `list_alerts`, `get_alert_details` | Threat = aggregated alerts per file/behaviour |
| `edr.process_tree` | R | API historical search (`ProcessName`, parent fields `TODO-verify`); alert `traceId` / `parentTraceId` / `parentsTraceId` | Console: Monitoring → threat → process graph |
| `edr.host_info` | R | API `GET /edr/v2/threats/{id}/affectedhosts`; ePO SaaS `GET /epo/v2/devices`; ePO on-prem `system.find`; HX MCP `get_host_details`, `resolve_hostname` | `maGuid` = agent GUID |
| `edr.search_telemetry` | R | API `POST /edr/v2/searches/historical` (stored telemetry) and `POST /edr/v2/searches/realtime` (live RTS) | RTS runs on online hosts only |
| `edr.file_prevalence` | R | API RTS `Files sha256 equals ...` / `ProcessHistory sha256`; `affectedHostCount` via affected hosts | |
| `edr.collect_artifacts` | R | manual (console); HX MCP `create_file_acquisition`, `trigger_triage` (state-changing on host: gate) | EDR cloud investigations `POST /edr/v2/investigations` |
| `edr.isolate_host` / `edr.release_host` | C | API `POST /edr/v2/remediation/threat` (`QuarantineHost` / `UnquarantineHost`) or `/edr/v2/remediation/host`; HX MCP `manage_containment` | Script `threat-remediate` (gated) |
| `edr.kill_process` | C | API `/edr/v2/remediation/threat` `StopProcess`; `/edr/v2/remediation/search` `killProcessByName` | |
| `edr.quarantine_file` | C | API `/edr/v2/remediation/threat` `StopAndRemove`; `/edr/v2/remediation/search` `removeFile` | Deletes the file: treat removal as D when no backup |
| `edr.add_ioc_block` | C | manual (ENS/TIE reputation or Expert Rules in ePO) | No confirmed API path; `TODO-verify` TIE reputation API |
| `edr.remediate_host` | D | manual | Named approver |
| `siem.search` | R | Helix API `GET /api/v1/search?query=<MQL>`, archive search; MCP `create_search` (mcp-helix) | dialect: Helix MQL (not in the contract list; set `dialect: mql`) |
| `siem.get_alert` | R | Helix API `GET /api/v3/alerts/{id}`; MCP `get_alert` | |
| `siem.update_alert` | R* | Helix API `POST /api/v3/alerts/{id}/notes` | |
| `siem.list_rules` | R | Helix API `GET /api/v1/rules`; MCP `list_rules` | |
| `siem.deploy_rule` | C | MCP `create_rule`, `update_rule` | Detection-engineering review |
| `asset.lookup` | R | ePO SaaS `GET /epo/v2/devices`, `/epo/v2/groups`; ePO on-prem `system.find` | |
| `vuln.findings` | R | manual | Not a Trellix strength; use the VM scanner |
| `ti.lookup` | E | manual (Trellix Insights / ATLAS, TIE) | `TODO-verify` API |
| `case.search` / `case.get` | R | Helix API / MCP `list_cases`, `get_case` | |
| `case.create` | R* | MCP `create_case`, `create_incident_from_alert` | |

## Tier C/D actions the servers expose (gate or deny)

**mcp-helix:** `helix_request` (generic, any method: deny), `create_case`, `suppress_alerts`, `unsuppress_alerts`,
`create_alert_suppression`, `delete_alert_suppression`, `create_white_list`, `update_white_list`, `delete_white_list`,
`create_rule`, `update_rule`, `delete_rule`, `create_rule_pack`, `update_rule_pack`, `delete_rule_pack`,
`enable_rule_pack`, `disable_rule_pack`, `import_rule`, `import_rule_pack`, `import_rule_packs`,
`import_rule_pack_from_org`, `create_search_list`, `update_search_list`, `delete_search_list`, `create_notice`,
`update_notice`, `delete_notice`, `create_pcap_job`, `update_pcap_job`, `delete_pcap_job`, `create_pcap_sensor`,
`update_pcap_sensor`, `delete_pcap_sensor`, `create_setting`, `update_setting`, `delete_setting`, `delete_table`,
`create_scheduled_search`, `update_scheduled_search`, `delete_scheduled_search`, `create_app_device`,
`create_incident_from_alert`, `delete_export_*`, `create_export_*`, `update_export_search_list`,
`update_analytics_trainings_flag`. Alert suppressions and whitelists silence detection: treat as tier C.

**HX on-prem server:** `manage_containment` (C: contain / release), `create_file_acquisition` (R on data, but runs on the
host: gate), `trigger_triage` (same), `update_static_host_set` (C: host sets drive policy).

**API (script):** `threat-remediate` (C) only with `--execute --confirm <threat_id>`.

## Gotchas

- **Gateway URL is tenant-specific.** Trellix docs use `https://api.manage.trellix.com` as the example; your onboarding
  email gives the real gateway. EDR UI regions (from Trellix's sample scripts): EU `soc.eu-central-1.trellix.com`,
  US-W `soc.trellix.com`, US-E `soc.us-east-1.trellix.com`, SY `soc.ap-southeast-2.trellix.com`, GOV `soc.mcafee-gov.com`.
- **Two IAM generations.** `iam.cloud.trellix.com/iam/v1.0/token` (Trellix samples) and older
  `iam.mcafee-cloud.com/iam/v1.1/token` (used by some integrations). If the IAM UI URL ends in `fireeye.com`, the
  tenant is on the FireEye IAM (Helix legacy): `TODO-verify` that flow.
- **Rate limits:** HTTP 429 with a `Retry-After` header (handled in Trellix's own scripts and in ours). Numbers are not
  published (`TODO-verify`).
- **Retention:** ePO SaaS events API keeps **3 days** (Elastic integration docs). Pull and store elsewhere for hunting.
- **JSON:API style.** Responses are `{data:[{type,id,attributes}], meta, links}`; paginate with `page[offset]` /
  `page[limit]` and follow `links.next`. Threat/alert time filters are **epoch milliseconds** (`from`, `to`).
- **Async searches:** RTS and historical searches return an ID; poll `/edr/v2/searches/queue-jobs/{id}` until HTTP
  **303** (done), then read results.
- **Remediation acts on threats or searches**, not on a raw host ID: threat remediation needs `threatId` +
  `affectedHostIds`; search remediation needs `searchId` + `rowIds`; host remediation needs an `investigationId`.
- Never copy `configfile.py` patterns from public sample repos that hard-code credentials.
