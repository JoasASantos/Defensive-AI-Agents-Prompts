# ExtraHop RevealX integration pack

Status label: **`mcp-official`**

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to ExtraHop RevealX network
detection and response (NDR). The operating skill is `skills/vendors/extrahop/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| RevealX 360 (SaaS console) | Detections, investigations, devices, device groups, network users, metrics; records with Premium Investigation |
| RevealX Enterprise (self-managed console / sensors) | Same API on-prem; records need an ExtraHop recordstore (EXA 5300), BigQuery or LogScale |
| Packet capture (Trace / packetstore) | PCAP search and download for a flow or time window |

ExtraHop is passive: it **does not block traffic itself**. Containment goes through integrations (EDR, firewall,
SOAR) or the products that own the control. The agent can tag devices, add them to the watchlist and manage
detection status, investigations and tuning rules.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| ExtraHop MCP Server (`exmcp`, prebuilt binaries in `dist/`; also `excli` CLI) | official | https://github.com/ExtraHop/agent-mcp | stdio (packet download only over stdio); `TODO-verify` other transports | RevealX 360: `EXTRAHOP_CLIENT_ID` + `EXTRAHOP_CLIENT_SECRET` (REST API credentials); RevealX Enterprise: `EXTRAHOP_API_KEY`. Console hostname as the first argument | 2026-12 (6 stars, last push 2026-10) |

Notes:
- Firmware: the README requires ExtraHop firmware **26.4 or later** for the current release (use release 0.0.161
  for 26.3, 0.0.120 for earlier firmware).
- The server **has no access controls of its own**: its privileges are those of the credentials. There is no
  read-only flag, so the read entry must use read-only credentials.
- ExtraHop also publishes agent skills (https://github.com/ExtraHop/agent-skills), including an
  `extrahop-rest-api` skill whose endpoint references were used to confirm the API in this pack.
- Verify the binary with the checksums in `dist/` before use; macOS needs the quarantine attribute removed.
- Tool names below were copied from the server README ("Tools" table).

### Tools (copied from README)

| Tool | Read/Write | Destructive (per README) |
|---|---|---|
| `get_exmcp_version`, `get_appliance_metadata`, `get_extrahop_help_docs_url` | Read | No |
| `search_detections`, `get_detection`, `search_detectionlogs`, `get_detectiontypemetadata`, `preview_tuningrule` | Read | No |
| `search_investigations`, `get_investigation` | Read | No |
| `search_devices`, `get_device`, `search_devicegroups`, `list_devices_in_devicegroup`, `search_devicetags`, `list_devicetags_for_device` | Read | No |
| `search_networkusers` | Read | No |
| `search_records` | Read | No |
| `execute_metric_query`, `search_metric_catalog` | Read | No |
| `get_eql_syntax`, `get_eql_schema`, `get_eql_fieldvalues` | Read | No |
| `download_pcap` | Read (writes a file on the server host) | No |
| `update_detection` | Write | Yes |
| `create_tuningrule` | Write | Yes |
| `create_investigation` | Write | No |
| `update_investigation`, `delete_investigation` | Write | Yes |
| `assign_devicetag_to_devices`, `unassign_devicetag_from_devices` | Write | No |

## Setup

Create REST API credentials: RevealX 360 client ID + secret (console path per
https://docs.extrahop.com/current/rx360-rest-api/#create-rest-api-credentials); RevealX Enterprise → API key (see
https://docs.extrahop.com/current/rest-api-guide/). Keep secrets in a keychain or secret manager.

```bash
git clone https://github.com/ExtraHop/agent-mcp.git && cd agent-mcp/dist && sha256sum -c *_checksums.txt
tar -xf exmcp-linux-amd64-<build>.tar.gz -C ~/bin/          # pick your platform
export EXTRAHOP_HOST=<tenant>.api.cloud.extrahop.com        # console hostname
export EXTRAHOP_CLIENT_ID=... EXTRAHOP_CLIENT_SECRET=...    # read-only credentials (RevealX 360)
# RevealX Enterprise instead: export EXTRAHOP_API_KEY=...
```

### Claude Code

```bash
claude mcp add extrahop -s project \
  -e EXTRAHOP_CLIENT_ID='${EXTRAHOP_CLIENT_ID}' -e EXTRAHOP_CLIENT_SECRET='${EXTRAHOP_CLIENT_SECRET}' \
  -- /abs/path/exmcp '<console-hostname>'
```

Or copy `mcp.json` from this folder into `.mcp.json`. Verify with `/mcp`. Tools appear as
`mcp__extrahop__search_detections` and so on.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "extrahop": {
      "type": "local",
      "command": ["/abs/path/exmcp", "<console-hostname>"],
      "environment": {
        "EXTRAHOP_CLIENT_ID": "{env:EXTRAHOP_CLIENT_ID}",
        "EXTRAHOP_CLIENT_SECRET": "{env:EXTRAHOP_CLIENT_SECRET}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`) — from the server README

```toml
[mcp_servers.extrahop]
command = "/abs/path/exmcp"
args = ["<console-hostname>"]
env_vars = ["EXTRAHOP_CLIENT_ID", "EXTRAHOP_CLIENT_SECRET"]   # RevealX Enterprise: ["EXTRAHOP_API_KEY"]
```

Optional packet downloads: set `EXTRAHOP_PCAP_DOWNLOAD_DIRECTORY=<dir>` (stdio only; files are written on the
server's filesystem and must be cleaned up by you). Leave it unset unless PCAP retrieval is needed.

## Least privilege

**Read credentials (tiers R/E)** — `extrahop` entry: NDR module access + **Full read-only** privileges. Add
**Packets** access (Packets only or higher) only if the analyst needs PCAP; packets can contain credentials and
reconstructable files, so treat that as sensitive access.

**Response credentials (tier R*/C)** — separate credentials, `extrahop-response` entry: NDR module access + **Full
write** (needed for device tags, tuning rules, investigations and detection status per the README). Full write
also allows much more through the REST API (alerts, triggers, device groups): keep these credentials out of the
read entry and out of scripts by default.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.get_alert` | R | `search_detections`, `get_detection`, `search_detectionlogs`, `get_detectiontypemetadata` | API `POST /api/v1/detections/search`, `GET /api/v1/detections/{id}` |
| `siem.update_alert` | R* | `update_detection` (response entry) | API `PATCH /api/v1/detections/{id}` (status, resolution, assignee, ticket) |
| `siem.list_rules` | R | manual / API `GET /api/v1/detections/rules/hiding` (tuning rules), `GET /api/v1/detections/formats` | Detection logic is vendor-managed (ML); tuning rules suppress |
| `siem.deploy_rule` | C | `create_tuningrule` (always `preview_tuningrule` first) | Suppresses detections: treat as a detection change |
| `ndr.flows` | R | `search_records` (`~flow`, `~tcp`, `~http`, `~ssl`...), `execute_metric_query` | API `POST /api/v1/records/search` (needs a recordstore / Premium Investigation) |
| `ndr.pcap` | R | `download_pcap` (stdio, download dir set) | API `GET`/`POST /api/v1/packets/search` |
| `dns.logs` | R | `search_records` with type `~dns` | Passive DNS from the wire |
| `proxy.logs` | R | `search_records` with type `~http` | Observed HTTP; not a proxy log |
| `asset.lookup` | R | `search_devices`, `get_device`, `search_devicegroups`, `list_devices_in_devicegroup` | API `POST /api/v1/devices/search`, `GET /api/v1/devices/{id}` |
| `user.lookup` | R | `search_networkusers` | Users observed on the wire (not HR context) |
| `case.search` / `case.get` | R | `search_investigations`, `get_investigation` | |
| `case.create` / `case.update` | R* | `create_investigation`, `update_investigation` | `delete_investigation` is destructive: deny |
| `fw.block_indicator`, `edr.isolate_host` | C | manual (ExtraHop integrations or the EDR / firewall pack) | ExtraHop has no blocking API |

Device tags (`assign_devicetag_to_devices`) and the watchlist (`POST /api/v1/watchlist/device/{id}`) are
annotations, not contract capabilities: allowed as R* with audit, but they can drive analysis priority and
integrations (for example a tag that triggers an EDR quarantine through SOAR): check before tagging.

## Tier C/D actions the server exposes (gate or deny)

- Deny on the read entry (they will fail anyway with read-only credentials, but deny in client permissions too):
  `update_detection`, `create_tuningrule`, `create_investigation`, `update_investigation`, `delete_investigation`,
  `assign_devicetag_to_devices`, `unassign_devicetag_from_devices`.
- `create_tuningrule` (C): hides detections for matching participants; tuning rules **cannot be deleted through the
  MCP server**; always `preview_tuningrule` and get detection-engineering approval.
- `delete_investigation` (D): deny for agents.
- `update_detection` (R*): allowed with audit on the response entry; closing a detection as `no_action_taken`
  is a verdict and must cite evidence.
- `download_pcap` (R, sensitive): packets may contain secrets and files; enable only where the analyst's machine
  hosts the server.

## Gotchas

- **Records availability:** `records/search` works only with RevealX 360 Premium Investigation or a RevealX
  Enterprise recordstore (EXA 5300/5300v, BigQuery, LogScale). Without it, use detections, metrics and packets.
- **Time format:** `from`/`until` are milliseconds since epoch or negative relative values (`-30m`, `-24h`);
  `until: 0` = now.
- **Auth:** RevealX 360 `POST https://<host>/oauth2/token` with HTTP Basic `client_id:client_secret` and
  `grant_type=client_credentials`; tokens are short-lived (`expires_in`, typically 3600 s). RevealX Enterprise
  uses `Authorization: ExtraHop apikey=<key>`.
- **Limits:** detections `limit` up to 20000 per call; records `limit` up to 10000 per call, then cursor
  (`context_ttl` + `POST /api/v1/records/cursor`). Record queries are limited to about one per 10 s (HTTP 429);
  other rate limits are not publicly documented (`TODO-verify`). Never run unfiltered 24 h+ aggregations over
  `~http`/`~flow`/`~ssl_open`: ExtraHop reports this can stall a console. The script retries on HTTP 429.
- **Deprecated endpoints:** `GET /detections` and `GET /devices` are deprecated in favor of the `search` POSTs.
- **API Explorer:** `https://<console>/api/v1/explore/` (spec at `/api/v1/api-docs`) shows the exact schema for
  your firmware.
