# VMware Carbon Black Cloud integration

Status: `api` (no MCP server known as of 2026-12). Carbon Black is now part of Broadcom; the developer docs
still live at `developer.carbonblack.com`.

## Products covered

| Product | Notes |
|---|---|
| **Carbon Black Cloud Endpoint Standard** (NGAV + behavioural EDR) | Alerts, devices, reputation overrides, quarantine |
| **Carbon Black Cloud Enterprise EDR** (formerly ThreatHunter) | Process search, process tree, event search, watchlists/feeds |
| **Live Response** | Remote shell on the sensor: files, processes, registry, memdump |
| Carbon Black EDR (on-prem, formerly Response) | **Not covered** here: different API (`cbapi` / `/api/v1/...`). `TODO-verify` if you need it |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| (none found) | none-known | — | — | — | 2026-12 |

Searches of GitHub, the `carbonblack` GitHub org and MCP registries found no Carbon Black Cloud MCP server.
Building blocks if you want to write one: the official Python SDK `carbon-black-cloud-sdk-python`
(https://github.com/carbonblack/carbon-black-cloud-sdk-python, MIT). Until then, use the stdlib script
`skills/vendors/vmware-carbon-black/scripts/vmware_carbon_black_api.py`, which agents can call through Bash.

## Setup

There is no MCP server to register. Expose the script instead:

```bash
export CBC_URL="https://defense.conferdeploy.net"   # your console hostname (see regional list below)
export CBC_ORG_KEY="ABCD1234"
export CBC_API_ID="${CBC_READ_API_ID}"
export CBC_API_SECRET="${CBC_READ_API_SECRET}"
python3 skills/vendors/vmware-carbon-black/scripts/vmware_carbon_black_api.py alerts --since 24h --limit 50
```

- **Claude Code:** allow the script in `.claude/settings.json` (`"Bash(python3 skills/vendors/vmware-carbon-black/scripts/vmware_carbon_black_api.py:*)"`) and **do not** allow `--execute`.
- **OpenCode / Codex:** same: run as a shell tool; keep the env vars in your shell profile or a secrets manager, never in `opencode.json` or `config.toml`.
- If an MCP server appears later, add it to `mcp.json` with the `{"mcpServers": {...}}` shape and env placeholders.

## Least privilege

All API keys use Access Level type **Custom** (types `API`, `LIVE_RESPONSE`, `SIEM` are deprecated).
Create two access levels under **Settings → API Access → Access Levels** and one key per level:

| Credential | Permissions (`.notation` name: operations) | Used for |
|---|---|---|
| `cbc-read` | `org.alerts`: READ · `device`: READ · `org.search.events`: CREATE, READ (search jobs need CREATE) · `org.reputations`: READ · `org.watchlists`: READ (`TODO-verify` exact name) | Tiers R/E |
| `cbc-respond` | `device.quarantine`: EXECUTE · `device.bg-scan`: EXECUTE · `org.reputations`: CREATE, DELETE · `org.alerts.dismiss` / `org.alerts.close`: EXECUTE | Tier C, after approval |
| `cbc-liveresponse` (optional, break-glass) | `org.liveresponse.session`: CREATE, READ, DELETE · `org.liveresponse.file`: READ (collection) · add `org.liveresponse.process` EXECUTE/DELETE only if kills are allowed | Collection (R) and kill (C) |

Never give an agent `org.liveresponse.file` CREATE/DELETE, `org.liveresponse.registry` write, or
`create process`: that is arbitrary code execution on endpoints (tier D).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` / `siem.get_alert` | R | api `POST /api/alerts/v7/orgs/{org_key}/alerts/_search`, `GET .../alerts/{id}` | First 10,000 results only; narrow the filter |
| `siem.update_alert` | R* | api `POST /appservices/v6/orgs/{org_key}/threat/{threat_id}/workflow` (state `DISMISSED`/`OPEN`) | v7 bulk `alerts/workflow` exists; body `TODO-verify` |
| `edr.host_info` / `asset.lookup` | R | api `POST /appservices/v6/orgs/{org_key}/devices/_search`, `GET .../devices/{device_id}` | Sensor version, policy, quarantine state, last contact |
| `edr.search_telemetry` | R | api `POST /api/investigate/v2/orgs/{org_key}/processes/search_jobs` + `GET .../{job_id}/results` | Enterprise EDR; async job |
| `edr.process_tree` | R | api `POST /api/investigate/v2/orgs/{org_key}/processes/summary_jobs` + `GET .../results?format=tree` | |
| `edr.file_prevalence` | R | api process search `process_hash:<sha256>` and count `device_id` | |
| `edr.collect_artifacts` | R | api Live Response `get file`, `process list`, `memdump`, `directory list` | Needs a Live Response key; log the session ID |
| `edr.isolate_host` / `edr.release_host` | C | api `POST /appservices/v6/orgs/{org_key}/device_actions` `QUARANTINE` toggle `ON`/`OFF` | Returns 204; verify device `quarantined` |
| `edr.add_ioc_block` | C | api `POST /appservices/v6/orgs/{org_key}/reputations/overrides` (`BLACK_LIST`, `SHA256`) | Rollback: `DELETE .../reputations/overrides/{id}` |
| `edr.kill_process` | C | api Live Response `kill` command | |
| `edr.quarantine_file` | C | manual (policy-driven) or Live Response `delete file` (tier D: irreversible) | No documented "quarantine this file" call confirmed |
| `edr.remediate_host` | D | manual | Reimage outside CBC |
| `siem.list_rules` | R | api watchlists (`/threathunter/watchlistmgr/v3/...`, `TODO-verify`) | |

## Tier C/D actions to gate or deny

No MCP server, so the gate is the script (`--execute --confirm <target>`) plus your client's Bash permissions.
- **Gate (C):** `device_actions` QUARANTINE ON/OFF, BACKGROUND_SCAN, reputation override create/delete, alert dismiss, Live Response `kill`.
- **Deny for agents (D):** Live Response `delete file`, `put file`, `create process`, `reg set value`, `reg delete key/value`, `device_actions` `UNINSTALL_SENSOR`/`DELETE_SENSOR`/`UPDATE_POLICY`/`BYPASS` (`TODO-verify` exact action names), reputation `WHITE_LIST` overrides (they weaken protection).

## Gotchas

- **Auth header:** `X-Auth-Token: {API Secret Key}/{API ID}`: the secret comes **first**.
- **Regional hostnames:** `https://defense.conferdeploy.net` (Prod 02), `https://dashboard.confer.net` (Prod 01), `https://defense-prod05.conferdeploy.net`, `https://defense-eu.conferdeploy.net` (EU), `https://defense-prodnrt.conferdeploy.net`, `https://defense-prodsyd.conferdeploy.net`, `https://defense-eap01.conferdeploy.net`. Use the one your console runs on.
- **Async search:** process search and summary jobs must be polled until `contacted == completed` (0.5 s sleep or backoff, 3 min timeout). Process event search must be repeated until `processed_segments == total_segments`.
- **Result windows:** alert search exposes the first 10,000 results (`start` is 1-based); device search up to 10k per page, `_scroll` with `search_after` beyond that; process results pages of up to 100 rows.
- **Rate limits:** HTTP 429 when exceeded; the vendor's Rate Limiting page has the numbers (`TODO-verify`).
- **Retention:** depends on the license (Enterprise EDR event retention is typically 30 days, `TODO-verify` for your tenant). Say so before concluding "no events".
- **Alerts v7** replaced the older alert APIs; scripts and SOAR plays written for older alert APIs (for example the `threat_cause_*` fields) need checking.

## Sources (checked 2026-12)
- Authentication: https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/
- Alerts v7: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/
- Devices: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/
- Process search: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/
- Reputation override: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/reputation-override-api/
- Live Response: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/live-response-api/
