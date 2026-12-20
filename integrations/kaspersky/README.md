# Kaspersky (KES / Security Center, KUMA SIEM, KATA / KEDR, Threat Intelligence)

Status: **`mcp-official`** for threat intelligence only (OpenTIP MCP server by KasperskyLab), **`mcp-community`** for
Security Center (KSC), **`api`** for KUMA and for KATA/KEDR Expert (sensors, alerts, network isolation, prevention rules).
Vendor skill: [`skills/vendors/kaspersky/SKILL.md`](../../skills/vendors/kaspersky/SKILL.md).
API CLI: `skills/vendors/kaspersky/scripts/kaspersky_api.py` (Python 3 stdlib only).

## Products covered
| Product | Role in a SOC | Interface |
|---|---|---|
| Kaspersky Endpoint Security (KES) managed by **Kaspersky Security Center (KSC)** 14/15 (Windows) or KSC Linux / Web Console | Endpoint protection, inventory, events, tasks | **KSC Open API** (JSON over HTTPS, port 13299) |
| **KUMA** (Kaspersky Unified Monitoring and Analysis Platform) | SIEM: alerts, normalized events, assets | **REST API** v1 / v2 / v2.1 (port 7223) |
| **KATA** (Anti Targeted Attack) / **KEDR** Expert | EDR/NDR: threat hunting, process trees, response (isolate, prevent execution, terminate, IOC scan) | Console; **response API** `/kata/response_api/v1/` (sensors, isolation, prevention rules, run tasks) and alert API `/kata/scanner/v1/sensors/<id>/detects`, TLS client-certificate auth (KATA docs 7.1) |
| KEDR Optimum / KES EDR in KSC | Root-cause graph, IOC scan, host isolation via KSC | KSC Web Console (manual); KSC tasks via API |
| **Kaspersky Threat Intelligence Portal (TIP)** | Commercial lookups, actor profiles, reporting, sandbox | REST API `https://tip.kaspersky.com/api` |
| **OpenTIP** (free tier) | Public reputation lookups | REST API `https://opentip.kaspersky.com/api/v1/` + official MCP |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Kaspersky OpenTIP MCP (`opentip-mcp`) | **official** (KasperskyLab GitHub org) | https://github.com/KasperskyLab/threat-intelligence/tree/master/opentip-mcp | stdio (`mcp.run(transport="stdio")`) | `OPENTIP_API_KEY` (header `x-api-key`) | 2026-12 |
| ksc-mcp | community (m7mdcc; 2 stars, 11 commits) | https://github.com/m7mdcc/ksc-mcp | stdio (`uv run ksc-mcp`) | KSC user/password: `KSC_HOST`, `KSC_USERNAME`, `KSC_PASSWORD`, `KSC_VERIFY_SSL` | 2026-12 |
| Threat Intelligence Portal MCP integration | official, announced (press release 2026-10-06) | https://www.kaspersky.com/enterprise-security/threat-intelligence-portal | TODO-verify | TODO-verify | 2026-12: no public setup docs or tool list found |
| KUMA | none-known | - | - | - | 2026-12 |
| KATA / KEDR | none-known | - | - | - | 2026-12 |

**OpenTIP MCP tools** (from `opentip.py`): `search_hash`, `search_domain`, `search_ip`, `search_url`,
`get_full_analysis_result`, `analyze_file` (uploads a local file to Kaspersky: tier E, **ask first**).

**ksc-mcp tools** (from README): `ksc_ping`, `ksc_list_hosts`, `ksc_get_host_details`, `ksc_list_tasks`,
`ksc_run_task` (state change: gate it), `ksc_get_task_state`.

> **Community server warning (ksc-mcp).** Very small project with one maintainer and inconsistent docs (README run
> paths disagree). Review the code, pin a commit, use a dedicated read-only KSC account, and keep `KSC_VERIFY_SSL=true`
> with the KSC CA trusted. Kaspersky's own research warns that malicious MCP servers are a supply-chain risk.

## Setup

Clone the official server: `git clone https://github.com/KasperskyLab/threat-intelligence && export OPENTIP_MCP_DIR=$PWD/threat-intelligence/opentip-mcp`.
Get an OpenTIP API key from your profile on https://opentip.kaspersky.com.

### Claude Code
```bash
claude mcp add kaspersky-opentip -e OPENTIP_API_KEY='${OPENTIP_API_KEY}' -- uv --directory "$OPENTIP_MCP_DIR" run opentip.py
# optional, community:
claude mcp add ksc -e KSC_HOST='${KSC_HOST}' -e KSC_USERNAME='${KSC_USERNAME}' -e KSC_PASSWORD='${KSC_PASSWORD}' \
  -e KSC_VERIFY_SSL=true -- uv --directory "$KSC_MCP_DIR" run ksc-mcp
```
Or merge [`mcp.json`](mcp.json) into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "kaspersky-opentip": {
      "type": "local",
      "command": ["uv", "--directory", "/path/to/threat-intelligence/opentip-mcp", "run", "opentip.py"],
      "environment": {"OPENTIP_API_KEY": "{env:OPENTIP_API_KEY}"},
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.kaspersky-opentip]
command = "uv"
args = ["--directory", "/path/to/threat-intelligence/opentip-mcp", "run", "opentip.py"]
env_vars = ["OPENTIP_API_KEY"]   # passed from your shell; TODO-verify key name on your Codex version
```

KUMA, KSC (without MCP) and TIP are used through `kaspersky_api.py` (env vars listed in its header).

## Least privilege

| Credential | Read (R/E) | Response (C) |
|---|---|---|
| KUMA token | Token of a dedicated KUMA user with a read-only role (e.g. *Junior analyst* / custom) scoped to the needed tenants; "Configuring permissions to access the API" in KUMA docs. Exact role names TODO-verify | Separate user with *Analyst* rights to close alerts or import active-list entries |
| KATA external system | An external system registered in KATA (UUID + TLS client certificate). The same identity can read alerts/sensors and change isolation/prevention: KATA has no read-only scope confirmed (`TODO-verify`), so keep this certificate out of the triage agent's default environment | Same certificate; use only after approval |
| KSC account | Internal KSC user with **Read** on the administration groups (Security roles: e.g. *Auditor* / *Security Officer* read rights; TODO-verify) | Separate account allowed to **execute tasks** (isolation, IOC scan, virus scan) on specific groups only |
| TIP token | Per-user TIP API token; quota-bound | n/a |
| OpenTIP key | Personal key, public-data lookups | n/a |

Never give agents a KSC *Main Administrator* or a KUMA *General administrator* token.

## Capability map

| Capability | Tier | MCP tool | API (`references/api.md`) | Notes |
|---|---|---|---|---|
| `ti.lookup` | E | `search_hash`, `search_ip`, `search_domain`, `search_url` (OpenTIP) | TIP `GET /api/{hash|ip|domain|url}/{value}`; OpenTIP `GET /api/v1/search/{type}?request=` | Public IOCs only without asking |
| `sandbox.submit` | E | `analyze_file`, `get_full_analysis_result` | OpenTIP `POST /api/v1/scan/file`; TIP Threat Analysis API (TODO-verify paths) | **Ask first**: uploads to Kaspersky |
| `siem.search` | R | - | KUMA `POST /api/v1/events` (SQL, `LIMIT` ≤ 1000) | dialect `sql` |
| `siem.get_alert` | R | - | KUMA `GET /api/v1/alerts?id=..&withEvents&withAffected` | |
| `siem.update_alert` | R* | - | KUMA `POST /api/v1/alerts/close` | Close only; assign not in v1 |
| `asset.lookup` | R | `ksc_list_hosts`, `ksc_get_host_details` | KUMA `GET /api/v1/assets`; KSC `HostGroup.FindHosts`, `HostGroup.GetHostInfo` | |
| `edr.host_info` | R | `ksc_get_host_details` | KSC `HostGroup.GetHostInfo` / `GetRunTimeInfo` | Protection status, last visible, OS |
| `edr.get_alert` | R | - | KATA `GET /kata/scanner/v1/sensors/<external_system_id>/detects`; KSC events: `EventProcessingFactory.CreateEventProcessingForHost` → `EventProcessing.GetRecordRange`; KUMA alerts from KSC/KATA sources | |
| `edr.search_telemetry`, `edr.process_tree`, `edr.file_prevalence` | R | - | manual: KATA/KEDR Expert **Threat Hunting** query builder; KUMA if EDR telemetry is forwarded | Queries in `skills/vendors/kaspersky/references/queries.md` |
| `vuln.findings` | R | - | KSC `VapmControlApi` (methods TODO-verify) | |
| `edr.isolate_host` / `edr.release_host` | **C** | `ksc_run_task` (only for a pre-built isolation task) | KATA `POST` / `DELETE /kata/response_api/v1/<ext>/settings?sensor_id=&settings_type=network_isolation`; KSC `Tasks.RunTask`; console **Isolate** | Script `kata-isolate` / `kata-release` (gated) |
| `edr.add_ioc_block` | **C** | - | KATA `POST /kata/response_api/v1/<ext>/settings?sensor_id=<id or all>&settings_type=prevention` (file hash); KES policy; KUMA active list import (if it feeds a block) | Not in the script: curl in `references/api.md` |
| `edr.kill_process`, `edr.quarantine_file` | **C** | - | manual: KEDR/KATA response actions; KSC IOC Scan task | |
| `edr.remediate_host` | **D** | - | manual | |

## Tier C/D tools exposed (gate or deny)
- `ksc_run_task` (ksc-mcp): runs **any** KSC task, including network isolation, virus scan, uninstall or remote
  install tasks. Put it under `ask` (approval) or `deny`; check the task type with `ksc_list_tasks` first.
- `analyze_file` (official OpenTIP): sends file content to Kaspersky (tier E, ask before non-public files).
- No other state-changing tools in either server.

Claude Code example: `{"permissions": {"ask": ["mcp__ksc__ksc_run_task", "mcp__kaspersky-opentip__analyze_file"]}}`.

## Gotchas
- **On-prem endpoints.** KSC and KUMA are self-hosted: URLs and certificates are yours. KSC listens on **13299**
  (Open API) and KUMA on **7223** (REST) by default; both are often blocked between networks.
- **KATA API auth** is a TLS client certificate bound to an external-system UUID registered on the Central Node;
  the alert API returns HTTP 429 when its request limit is exceeded. Endpoint paths above are from the KATA 7.1 docs;
  check your version's docs (4.x–7.x pages differ).
- KSC Open API is **session/connection based** (`Session.StartSession` → `X-KSC-Session`), uses iterators/accessors
  (`ChunkAccessor`, `EventProcessing`) that must be released, and host IDs are KSC GUIDs (`KLHST_WKS_HOSTNAME`), not
  display names (`KLHST_WKS_DN`).
- Virtual Administration Servers need header `X-KSC-VServer` (base64 name).
- KUMA v1 alerts/assets pages are **250 rows**; event SQL needs `LIMIT` ≤ 1000 and a `period`; with several storage
  clusters you must pass `ClusterID`. KUMA docs state no request-rate limit ("Intensity of requests: unlimited").
- KUMA multi-tenant: tokens only see tenants where the user has a role.
- **TIP** quotas are per licence; timed-out requests still count. Accept the Terms and the AI Technology Usage
  Agreement once before using the Threat Lookup API. OpenTIP returns **403** when the quota is exceeded.
- Sanctions/regulatory restrictions on Kaspersky products vary by country: confirm the tool is permitted in your
  jurisdiction before automating.

Sources (checked 2026-12): https://github.com/KasperskyLab/threat-intelligence (opentip-mcp/README.md, opentip.py),
https://github.com/m7mdcc/ksc-mcp, https://support.kaspersky.com/help/KSC/15.2/KSCAPI/index.html,
https://support.kaspersky.com/KUMA/3.2/en-US/217973.htm, https://support.kaspersky.com/KUMA/3.2/en-US/222308.htm,
https://tip.kaspersky.com/Help/api/apis/tip-threat-lookup-api,
https://support.kaspersky.com/KATA/7.1/en-US/227251.htm, https://support.kaspersky.com/KATA/7.1/en-US/181506.htm,
https://www.kaspersky.com/about/press-releases/ai-on-the-right-side-kaspersky-accelerates-threat-intelligence-workflows-with-new-ai-features.
