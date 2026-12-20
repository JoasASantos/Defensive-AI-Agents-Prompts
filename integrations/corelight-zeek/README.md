# Corelight / Zeek / Suricata: integration pack

Status: `mcp-community` (Zeek/Suricata log servers) + `api` (Corelight Investigator GraphQL) + local log parsing.
Corelight's own MCP server is in **private preview** for existing customers.

## Products covered
- **Open-source Zeek** logs (`conn`, `dns`, `http`, `ssl`, `x509`, `files`, `notice`, `weird`, `smb_*`, `dce_rpc`,
  `kerberos`, `ntlm`, `rdp`, `ssh`, `dhcp`, `software`, `known_*`), TSV or JSON.
- **Suricata** EVE JSON (`alert`, `dns`, `http`, `tls`, `flow`, `fileinfo`) and `fast.log`.
- **Corelight** sensors (Zeek-based logs with Corelight additions such as `conn.community_id`, Suricata alerts,
  Encrypted Traffic Collection notices) usually shipped to a SIEM; **Corelight Investigator** (SaaS) alerts,
  detections and log search via a public GraphQL API.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Corelight MCP server | official, private preview (existing customers; works through Splunk, Elastic or LogScale) | https://corelight.com/blog/mcp-network-security | `TODO-verify` | `TODO-verify` | 2026-12 |
| `zeek-mcp` (Lidless Labs) | community (GitHub org `lidless-labs`, ~4 stars, MIT, npm `zeek-mcp@4.0.0`) | https://github.com/lidless-labs/zeek-mcp | stdio (`zeek-mcp`), streamable HTTP (`zeek-mcp-http`, `/mcp`, bearer token) | local log files; optional TheHive/MISP API keys | 2026-12 |
| `Zeek-MCP` (Gabbo01) | community (~7 stars, Apache-2.0, Python) | https://github.com/Gabbo01/Zeek-MCP | stdio or SSE | none (runs Zeek locally on a PCAP) | 2026-12 |

> **Community servers:** review the code, pin a version or commit, run with least privilege (read-only mount of
> the log directory, no write access to sensors), and keep mutation disabled.

### `zeek-mcp` (Lidless Labs) tools (copied from the README, checked 2026-12)
Read: `zeek_query_connections`, `zeek_connection_summary`, `zeek_long_connections`, `zeek_query_dns`, `zeek_dns_summary`,
`zeek_dns_tunneling_check`, `zeek_query_http`, `zeek_suspicious_http`, `zeek_query_ssl`, `zeek_expired_certs`,
`zeek_query_files`, `zeek_executable_downloads`, `zeek_query_notices`, `zeek_query_ssh`, `zeek_ssh_bruteforce`,
`zeek_query_kerberos`, `zeek_query_ntlm`, `zeek_query_rdp`, `zeek_query_smb`, `zeek_query_dce_rpc`, `zeek_query_dhcp`,
`zeek_dhcp_asset_map`, `zeek_investigate_host`, `zeek_investigate_uid`, `zeek_software_inventory`, `zeek_detect_beaconing`,
`zeek_detect_anomalies`, `zeek_ja3_fingerprints`, `zeek_ja3_hunt`, `zeek_network_baseline`, `zeek_detect_outliers`,
`suricata_query_alerts`, `suricata_alert_summary`, `suricata_correlate_zeek`, `suricata_eve_stats`, `pcap_list`,
`thehive_search_cases`, `misp_search_iocs`, `misp_bulk_lookup`, `nids_sensor_status`.
**Gated (write):** `pcap_analyze` (runs Zeek replay, writes analysis files), `thehive_create_alert`, `thehive_create_case`,
`misp_add_event`. They require `ZEEK_ALLOW_MUTATION=1` at start and `confirm: true` per call.

Environment (subset): `ZEEK_LOG_DIR`, `ZEEK_LOG_ARCHIVE`, `ZEEK_LOG_FORMAT` (`json`/`tsv`), `ZEEK_MAX_RESULTS`,
`ZEEK_MAX_DATE_RANGE_DAYS`, `SURICATA_EVE_LOG`, `SURICATA_FAST_LOG`, `PCAP_DIR`, `ZEEK_MCP_HTTP_TOKEN` (HTTP mode,
≥ 32 chars), `THEHIVE_URL`/`THEHIVE_API_KEY`, `MISP_URL`/`MISP_API_KEY`, `ZEEK_ALLOW_MUTATION`.

### `Zeek-MCP` (Gabbo01) tools
`execzeek` (runs Zeek on a PCAP; **deletes existing `.log` files in its working directory**: run it in a dedicated
scratch directory only) and `parselogs`.

## Setup (Lidless Labs `zeek-mcp`, read-only)

### Claude Code
```bash
claude mcp add zeek --env ZEEK_LOG_DIR=/opt/zeek/logs/current --env ZEEK_LOG_FORMAT=json \
  --env SURICATA_EVE_LOG=/var/log/suricata/eve.json -- npm exec --yes --package=zeek-mcp@4.0.0 -- zeek-mcp
```

### OpenCode (`opencode.json`)
```json
{ "mcp": { "zeek": { "type": "local",
  "command": ["npm", "exec", "--yes", "--package=zeek-mcp@4.0.0", "--", "zeek-mcp"],
  "environment": { "ZEEK_LOG_DIR": "{env:ZEEK_LOG_DIR}", "ZEEK_LOG_FORMAT": "json", "SURICATA_EVE_LOG": "{env:SURICATA_EVE_LOG}" } } } }
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.zeek]
command = "npm"
args = ["exec", "--yes", "--package=zeek-mcp@4.0.0", "--", "zeek-mcp"]
env = { ZEEK_LOG_DIR = "/opt/zeek/logs/current", ZEEK_LOG_FORMAT = "json", SURICATA_EVE_LOG = "/var/log/suricata/eve.json" }
```
Do not set `ZEEK_ALLOW_MUTATION`, `THEHIVE_API_KEY` or `MISP_API_KEY` in the read profile.

### Corelight in a SIEM
Most Corelight deployments send logs to Splunk, Elastic, Sentinel, Chronicle or LogScale. Then the SIEM pack's
`siem.search` is the primary path and this skill provides the Zeek field knowledge and queries.

## Least privilege

| Profile | Access | Used for |
|---|---|---|
| **Read (tiers R/E)** | Read-only mount of Zeek/Suricata log dirs; Investigator API key (alerts, detections, logs are read APIs); SIEM read role | Hunting, triage, dashboards |
| **Write (R\*)** | `ZEEK_ALLOW_MUTATION=1` + TheHive/MISP keys, separate server instance | Case/alert creation |
| **Sensor admin (C)** | Corelight sensor `admin` user / Fleet Manager (Suricata rules, Intel framework) | Never given to an agent; change via change management |

Corelight Sensor API (via the open-source `corelight-client`) has `admin` and read-only `monitor` users; use `monitor`
for any automation (`TODO-verify` command set on your sensor with `corelight-client --help`).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ndr.flows` | R | `zeek_query_connections`, `zeek_connection_summary`, `zeek_long_connections` / script `logs conn.log` | conn.log |
| `dns.logs` | R | `zeek_query_dns`, `zeek_dns_summary`, `zeek_dns_tunneling_check` / script `logs dns.log` | |
| `proxy.logs` | R | `zeek_query_http`, `zeek_suspicious_http` | cleartext HTTP only; TLS via `zeek_query_ssl` |
| `ndr.pcap` | R | `pcap_list`; Corelight Smart PCAP (UI) | `pcap_analyze` is gated |
| `siem.get_alert` | R | `suricata_query_alerts`, `zeek_query_notices` / Investigator `alerts`, `detections` | |
| `siem.search` | R | Investigator `createLogJob` (LogScale syntax, ≤ 48 h) / SIEM pack | dialect `cql` for Investigator |
| `asset.lookup` | R | `zeek_dhcp_asset_map`, `zeek_software_inventory`, `zeek_investigate_host` | known_hosts/known_services |
| `edr.file_prevalence` | R | `zeek_query_files`, `zeek_executable_downloads` (hashes in files.log) | network view only |
| `ti.lookup` | E | `misp_search_iocs`, `misp_bulk_lookup` | Only if MISP is configured |
| `case.create` | R* | `thehive_create_alert`, `thehive_create_case` (gated) | |
| `fw.block_indicator` | C | manual (Zeek Intel / firewall pack) | NDR is passive |

## Tier C/D and write tools to gate
`pcap_analyze`, `thehive_create_alert`, `thehive_create_case`, `misp_add_event` (Lidless Labs; gated by the server
too), `execzeek` (Gabbo01; deletes `.log` files in its working dir). Deny them in the client unless needed.

## Gotchas
- Zeek rotates logs hourly into dated directories (`/opt/zeek/logs/YYYY-MM-DD/conn.HH:MM:SS-HH:MM:SS.log.gz`); `current/`
  only holds the open hour.
- TSV vs JSON: TSV uses `-` for unset and `(empty)` for empty sets; JSON omits unset fields.
- `ts` is epoch seconds (UTC). Corelight JSON may use ISO 8601 `ts`; Investigator uses Unix seconds for `start_ts`/`end_ts`.
- Use `uid` to join across Zeek logs and `community_id` to join Zeek with Suricata and other tools.
- Investigator API: 50 requests/min, 250/hour, 5000/day; log jobs max 48 h window, max 5000 results; jobs expire
  after 90 s without polling; regional endpoints (us, eu, me, apac); max 20 active API keys per tenant.

Sources (checked 2026-12): https://github.com/lidless-labs/zeek-mcp, https://github.com/Gabbo01/Zeek-MCP,
https://corelight.com/blog/mcp-network-security, https://eu.investigator.corelight.com/docs/api.html, https://docs.zeek.org/
