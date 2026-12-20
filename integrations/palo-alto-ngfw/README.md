# Palo Alto Networks NGFW integration pack (PAN-OS, Panorama, Strata Cloud Manager)

Status label: `mcp-community` (no official PAN-OS MCP server found; checked: 2026-12).
Vendor operating skill: `skills/vendors/palo-alto-ngfw/SKILL.md`.

## Products covered
- **PAN-OS next-generation firewalls** (PA-Series hardware, VM-Series, CN-Series): traffic, threat, URL,
  WildFire, User-ID, GlobalProtect, decryption and config/system logs; security policy; objects; User-ID tags.
- **Panorama**: device groups, pre/post rules, managed devices, log collectors, commit and push.
- **Strata Cloud Manager (SCM)** / Prisma Access configuration: covered only at the "manual / API" level here
  (TODO-verify: the SCM REST API uses OAuth2 client credentials via the Palo Alto Networks identity service;
  confirm scopes and endpoints on pan.dev before use).
- **External Dynamic Lists (EDLs)**: the firewall *pulls* a text list from a web server you control. Blocking via
  an EDL means editing that list (outside the firewall), which this pack treats as tier C.

Cortex XDR / XSIAM are a separate pack: `integrations/palo-alto-cortex-xdr/`.

## MCP servers

| Name | Type | URL | Transport | Auth | Notes | Checked |
|---|---|---|---|---|---|---|
| Palo-MCP (Apius Technologies SA) | community | https://github.com/apius-tech/Palo-MCP | stdio (npx) | `PANOS_HOST` + `PANOS_API_KEY` (XML API key); multi-firewall via `PANOS_FIREWALLS_CONFIG` | MIT, ~35 stars, active (pushed 2026-12). 117 tools in 16 modules, each tagged `[READ-ONLY]`, `[MODIFIES CONFIG]` or `[ADVANCED]`. Write tools exist: read-only API key strongly recommended | 2026-12 |
| pan-os-mcp (edoscars) | community | https://github.com/edoscars/pan-os-mcp | stdio (Python) | XML API key | Smaller, Python 3.13+. Tool names not verified here (TODO-verify) | 2026-12 |
| node804-panos-mcp | community | https://pypi.org/project/node804-panos-mcp/ | stdio | TODO-verify | "Token-efficient" server for PAN-OS and Panorama; not reviewed (TODO-verify) | 2026-12 |
| Palo Alto Networks MCP server (Prisma AIRS) | official | https://docs.paloaltonetworks.com/ai-runtime-security | http | `x-pan-token` or OAuth2 | **Not a firewall-management server**: it scans AI agent/MCP traffic (AI Runtime Security). Not mapped here | 2026-12 |

> **Community server warning.** Review the code, pin a commit (`npx -y github:apius-tech/Palo-MCP#<commit-sha>`),
> and give it an API key whose admin role is read-only. The server can stage config (`set_config`,
> `add_security_rule`, ...) and `commit`; the API key's role is the real control, not the client.

Tool names below were copied from the server source (`src/tools/*.ts`, `server.tool("<name>", ...)`), checked 2026-12.
To list them yourself: run `/mcp` in Claude Code, or send `tools/list` with any MCP inspector.

## Setup

Generate an API key for a dedicated **read-only** admin (see Least privilege), then:

### Claude Code
```bash
claude mcp add panos \
  -e PANOS_HOST="${PANOS_HOST}" -e PANOS_API_KEY="${PANOS_API_KEY}" \
  -- npx -y github:apius-tech/Palo-MCP#<commit-sha>
```
Or copy `integrations/palo-alto-ngfw/mcp.json` into your project `.mcp.json` (Claude Code expands `${VAR}`).

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "panos": {
      "type": "local",
      "command": ["npx", "-y", "github:apius-tech/Palo-MCP#<commit-sha>"],
      "environment": { "PANOS_HOST": "{env:PANOS_HOST}", "PANOS_API_KEY": "{env:PANOS_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.panos]
command = "npx"
args = ["-y", "github:apius-tech/Palo-MCP#<commit-sha>"]
env = { PANOS_HOST = "fw01.example.internal" }
# forward the secret from your shell instead of writing it here (option name TODO-verify for your Codex version)
env_vars = ["PANOS_API_KEY"]
```

Multi-firewall: the server's `npx panos-keygen --host ... --user ... --name ...` helper writes a firewalls config file
(`PANOS_FIREWALLS_CONFIG`); keep that file outside the repo with mode 0600.

## Least privilege

| Credential | Use | Role |
|---|---|---|
| `PANOS_API_KEY` (read) | Tiers R/E: logs, config read, op `show` commands | Dynamic role **Superuser (read-only)** / **Device administrator (read-only)**, or a custom Admin Role Profile whose XML API tab enables only *Report*, *Log*, *Configuration* and *Operational Requests* with read-only Web UI/CLI rights (verify that your PAN-OS version enforces read-only for API config calls: TODO-verify). Disable *Commit*, *Import*, *Export*, *User-ID Agent*. Restrict the management interface's permitted IPs |
| `PANOS_RESPONSE_API_KEY` (response) | Tier C: User-ID tag register/unregister (DAG block) | Separate admin with XML API → *User-ID Agent* only (no config, no commit) |
| Change-management account | Tier C rule changes and commit | Human-held; separate role with *Configuration* + *Commit*. Not given to agents by default |
| Panorama | Device-group read | `Panorama read-only` / custom Panorama admin role; `target=<serial>` for device-specific calls |

Keys are generated per admin with `type=keygen`; rotate them and set an API key lifetime (Device → Setup →
Management → Authentication Settings → *API Key Lifetime*). Different read and response keys make every tier-C call attributable.

## Capability map

| Capability | Tier | MCP tool (Palo-MCP) / API / manual | Notes |
|---|---|---|---|
| `fw.traffic_logs` | R | `get_traffic_logs` (query + nlogs) · API `type=log&log-type=traffic` | Log filter syntax in `skills/vendors/palo-alto-ngfw/references/queries.md` |
| `proxy.logs` | R | `get_url_filter_logs` · API `log-type=url` | URL filtering log = SWG view |
| `siem.get_alert` | R | `get_threat_logs` · API `log-type=threat` | Threat log = IPS/AV/spyware/WildFire verdicts |
| `siem.search` | R | `get_traffic_logs`/`get_threat_logs`/`get_system_logs`/`get_config_logs` · API `type=log` | Firewall-local or Panorama logs only; SIEM copy is often better for long ranges |
| `fw.get_rules` | R | `get_security_rules`, `get_nat_rules`, `get_address_objects`, `get_address_groups`, `panorama_get_pre_rules`, `panorama_get_post_rules` · API `type=config&action=show` | |
| `dns.logs` | R | API `log-type=threat` with `(subtype eq spyware)` DNS signatures; DNS Security logs | TODO-verify per PAN-OS version (DNS Security subtypes) |
| `asset.lookup` / `idp.get_user` | R | `get_userid_mappings`, `get_globalprotect_users`, `get_arp_table`, `get_dhcp_leases` | User-ID IP→user mapping |
| `fw.block_indicator` | C | API `type=user-id` register IP→tag (DAG used by a deny rule) · EDL file edit (manual) · `add_address_object` + group (needs commit) | Preferred: DAG tag with timeout, no commit needed |
| `fw.change_rule` | C | `add_security_rule`, `set_security_rule_disabled`, `move_security_rule`, `set_config` + `commit` | Human change process |
| `ndr.pcap` | R | manual (Monitor → Packet Capture / threat PCAP export) | TODO-verify API export of threat PCAPs |

## Tier C/D actions exposed by the MCP server (gate or deny)

Deny these in client permissions unless a change workflow is in place:
`set_config`, `delete_config`, `commit`, `panorama_commit`, `panorama_push_to_devices`,
`add_security_rule`, `move_security_rule`, `delete_security_rule`, `set_security_rule_disabled`,
`add_nat_rule`, `move_nat_rule`, `delete_nat_rule`, `set_nat_rule_disabled`,
`add_pbf_rule`, `move_pbf_rule`, `delete_pbf_rule`, `set_pbf_rule_disabled`,
`add_qos_rule`, `move_qos_rule`, `delete_qos_rule`, `set_qos_rule_disabled`,
`add_decryption_rule`, `move_decryption_rule`, `delete_decryption_rule`, `set_decryption_rule_disabled`,
`add_address_object`, `add_address_group`, `add_service_object`, `add_service_group`, `add_tag`,
`delete_address_object`, `delete_address_group`, `delete_service_object`, `delete_service_group`, `delete_tag`,
`add_static_route`, `delete_static_route`, all `panorama_add_*`, `panorama_move_*`, `panorama_delete_*`.
Treat `run_op_command` as **tier C** too: operational commands include `request`, `clear`, `debug` and `test`,
not just `show`. Allow it only with a read-only role, or deny it and use the read tools.

Claude Code example (`.claude/settings.json`):
```json
{ "permissions": { "deny": ["mcp__panos__commit", "mcp__panos__set_config", "mcp__panos__delete_config",
  "mcp__panos__panorama_commit", "mcp__panos__panorama_push_to_devices", "mcp__panos__run_op_command"] } }
```

## Gotchas
- **Logs are async jobs**: `type=log` returns a job ID; poll `action=get` until `FIN`. `nlogs` max 5000, page with `skip`.
  Panorama queries span log collectors and are slower.
- **Concurrency**: Palo Alto recommends at most ~5 concurrent XML API calls; heavy log queries compete with the management plane.
- **Candidate vs running config**: `action=get` reads the candidate config (may include uncommitted changes),
  `action=show` reads the running config. Investigate with `show`.
- **Commit is global per admin scope** (and partial commits by admin are version-dependent): never let an agent
  commit someone else's pending changes.
- DAG tag registrations are runtime state, not config: they survive commit, a timeout (0–2,592,000 s) expires them,
  and Panorama can redistribute them (User-ID redistribution). Check `show object registered-ip all`.
- Timestamps in log filters use the firewall's local time zone (`receive_time geq '2026/12/01 00:00:00'`). Convert to UTC in reports.
- Log retention is bounded by disk/log-collector quota; older data lives in your SIEM or Strata Logging Service.
- Self-signed management certificates: install the CA (`PANOS_CA_BUNDLE`) instead of disabling verification.
