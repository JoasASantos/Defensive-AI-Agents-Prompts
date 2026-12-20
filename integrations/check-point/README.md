# Check Point integration pack

Status label: **`mcp-official`**

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Check Point Quantum
(Security Management / Multi-Domain / Smart-1 Cloud), Check Point threat services and Harmony Email &
Collaboration. The operating skill is `skills/vendors/check-point/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Quantum Security Management / MDS / Smart-1 Cloud (Management Web API) | Access and NAT rulebases, objects, gateways, where-used, packet simulation; blocking and rule changes (publish + install policy) |
| Quantum logs (SmartLog / SmartEvent via `show-logs`) | Firewall, IPS, URL Filtering, Anti-Bot, Threat Emulation logs; admin audit (`check_user_changes`) |
| Threat Prevention policy (IPS, Anti-Bot, AV, indicators) | Threat profiles, IPS protections per CVE, IOC feeds and threat indicators |
| ThreatCloud Reputation Service | URL, IP and file-hash reputation |
| Threat Emulation (cloud) | Sandbox file submission and reports |
| Harmony Email & Collaboration | Email events and entities, headers/body reading, quarantine and restore |
| Quantum gateways (Gaia / gateway CLI) | Read-only diagnostics (connections, HA, routes) |

Infinity Portal products with their own APIs (Harmony Endpoint, Infinity Events / XDR) are not mapped here:
their API paths could not be confirmed from public docs (`TODO-verify`).

## MCP servers

All official servers live in one monorepo, one npm package per domain (Node.js, `npx @chkp/<pkg>`).

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `@chkp/quantum-management-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/management | stdio (default); streamable HTTP (`--transport http`) | `MANAGEMENT_HOST` + `API_KEY` (or `USERNAME`/`PASSWORD`), or `S1C_URL` + `API_KEY`; `MANAGEMENT_DOMAIN` for MDS | 2026-12 (repo commit 29e3595, 49 stars, MIT) |
| `@chkp/management-logs-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/management-logs | stdio; HTTP | same as management | 2026-12 |
| `@chkp/threat-prevention-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/threat-prevention | stdio; HTTP | same as management | 2026-12 |
| `@chkp/https-inspection-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/https-inspection | stdio; HTTP | same as management | 2026-12 |
| `@chkp/reputation-service-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/reputation-service | stdio; HTTP | `API_KEY` (Reputation Service key) | 2026-12 |
| `@chkp/threat-emulation-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/threat-emulation | stdio; HTTP | `API_KEY` (Threat Emulation key) | 2026-12 |
| `@chkp/harmony-email-mcp` | official | https://github.com/CheckPointSW/mcp-servers/tree/main/packages/harmony-email | stdio; HTTP | `HEC_DOMAIN`, `HEC_CLIENT_ID`, `HEC_SECRET` | 2026-12 |
| `@chkp/quantum-gw-cli-mcp`, `@chkp/argos-erm-mcp`, `@chkp/checkpoint-waf-mcp`, `@chkp/quantum-gaia-mcp`, others (21 in total) | official | https://github.com/CheckPointSW/mcp-servers | stdio; HTTP | per package README | 2026-12 |
| `checkpoint-security-mcp-servers` (ngardiner) | community | https://github.com/ngardiner/checkpoint-security-mcp-servers | `TODO-verify` | `TODO-verify` | 2026-12 (1 star, last push 2025-06: inactive) |

Notes:
- Tool names below were copied from the server sources (`packages/<pkg>/src/**/*.ts`, `server.tool(...)` /
  `registerTool(...)` calls) at commit 29e3595. The READMEs describe features only. List them live with `/mcp`
  in Claude Code or a `tools/list` call.
- **The Management, Logs, Threat-Prevention and HTTPS-Inspection servers only register `show_*`, `find_*`,
  `where_used`, `simulate_packet` and log-query tools: no add/set/publish/install tools.** Blocking and rule
  changes go through the Management API (script or SmartConsole).
- The HTTP transport "has no built-in authentication and no TLS" (package README). Keep stdio, or put it behind
  an authenticated TLS reverse proxy bound to `127.0.0.1`.
- Telemetry: the servers send anonymous usage statistics unless `TELEMETRY_DISABLED=true` / `--no-telemetry`.
- Community server: review the code, pin a commit, run with least privilege; not mapped in `capabilities.yaml`.

## Setup

```bash
export CHKP_MGMT_HOST=mgmt.example.internal      # MCP servers; or CHKP_S1C_URL=<Smart-1 Cloud "Web-API" URL>
export CHKP_MGMT_URL=https://$CHKP_MGMT_HOST/web_api   # API script (Smart-1 Cloud: the Web-API URL)
export CHKP_API_KEY=...                          # read-only administrator's API key (see least privilege)
export CHKP_REPUTATION_API_KEY=...               # optional, Reputation Service
export HEC_DOMAIN=... HEC_CLIENT_ID=... HEC_SECRET=...   # optional, Harmony Email & Collaboration
```

### Claude Code

```bash
claude mcp add chkp-mgmt -s project -e MANAGEMENT_HOST='${CHKP_MGMT_HOST}' -e API_KEY='${CHKP_API_KEY}' \
  -e TELEMETRY_DISABLED=true -- npx -y @chkp/quantum-management-mcp
claude mcp add chkp-logs -s project -e MANAGEMENT_HOST='${CHKP_MGMT_HOST}' -e API_KEY='${CHKP_API_KEY}' \
  -e TELEMETRY_DISABLED=true -- npx -y @chkp/management-logs-mcp
claude mcp add chkp-reputation -s project -e API_KEY='${CHKP_REPUTATION_API_KEY}' \
  -e TELEMETRY_DISABLED=true -- npx -y @chkp/reputation-service-mcp
```

Or copy `mcp.json` from this folder into the project's `.mcp.json`. Tools appear as `mcp__chkp-mgmt__show_access_rulebase` and so on.
Smart-1 Cloud: replace `MANAGEMENT_HOST` with `S1C_URL`. MDS: add `MANAGEMENT_DOMAIN`. Pin a version
(`@chkp/quantum-management-mcp@<version>`) in production.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "chkp-mgmt": {
      "type": "local",
      "command": ["npx", "-y", "@chkp/quantum-management-mcp"],
      "environment": {"MANAGEMENT_HOST": "{env:CHKP_MGMT_HOST}", "API_KEY": "{env:CHKP_API_KEY}", "TELEMETRY_DISABLED": "true"}
    },
    "chkp-logs": {
      "type": "local",
      "command": ["npx", "-y", "@chkp/management-logs-mcp"],
      "environment": {"MANAGEMENT_HOST": "{env:CHKP_MGMT_HOST}", "API_KEY": "{env:CHKP_API_KEY}", "TELEMETRY_DISABLED": "true"}
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.chkp-mgmt]
command = "npx"
args = ["-y", "@chkp/quantum-management-mcp"]
env_vars = ["MANAGEMENT_HOST", "API_KEY"]   # export MANAGEMENT_HOST / API_KEY from CHKP_* before launch

[mcp_servers.chkp-logs]
command = "npx"
args = ["-y", "@chkp/management-logs-mcp"]
env_vars = ["MANAGEMENT_HOST", "API_KEY"]
```

## Least privilege

**Read administrator (tiers R/E)**: a dedicated API administrator with a **Read Only All** permission profile
(or a custom read-only profile with Logs/Monitoring enabled), authentication by API key, restricted to the needed
domains on MDS. The script also logs in with `"read-only": true`, so the session cannot take write locks.
Reputation / Threat Emulation keys are separate products keys (tier E: ask before submitting non-public files).

**Response administrator (tier C)**: a separate API administrator whose custom profile allows only object
edits on a dedicated block group (for example `AI_Blocklist`), Publish and Install Policy on the relevant
packages. Never give agents Super User, Manage Administrators or Gaia access. Keep its API key in a different
secret.

Harmony Email: the MCP server's actions (quarantine/restore) use the same HEC API key; create a read-only key for
the read server if your tenant supports scoped keys (`TODO-verify`), or omit the action tools.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `fw.get_rules` | R | `show_access_rulebase`, `show_access_rule`, `show_access_layers`, `show_nat_rulebase`, `show_packages`, `find_zero_hits_rules`, `simulate_packet` (chkp-mgmt); `show_https_rulebase` (https-inspection) | API `show-access-rulebase` |
| `fw.traffic_logs` | R | `run_logs_query`, `get_next_query_page`, `build_logs_query_filter` (chkp-logs) | API `show-logs` |
| `siem.search` | R | `run_logs_query` | Check Point log filter syntax (`blade:Firewall AND action:Drop`) |
| `proxy.logs` | R | `run_logs_query` with `blade:"URL Filtering"` | |
| `dns.logs` | R | `run_logs_query` (Anti-Bot / DNS Security blades) | Depends on blades logged |
| `asset.lookup` | R | `show_hosts`, `management__show_objects`, `management__show_object`, `where_used`, `show_simple_gateways` | Objects in the management DB, not a CMDB |
| `ti.lookup` | E | `reputation_ip`, `reputation_url`, `reputation_file` (chkp-reputation) | ThreatCloud |
| `sandbox.submit` | E | `upload_file`, `query_file`, `download_report` (threat-emulation) | Ask first for non-public files |
| `vuln.intel` | E | `check_cve_protection`, `show_threat_protections` (threat-prevention) | Whether an IPS protection covers a CVE and its action |
| `email.search`, `email.get_message` | R | `query_events`, `query_entities`, `get_entity`, `read_email_headers`, `read_email_body` (harmony-email) | |
| `email.purge` | D | `action_quarantine`, `action_quarantine_batch` (harmony-email) | Dry run first, then `confirm: true` (per README); rollback `action_restore` |
| `fw.block_indicator` | C | API: `add-host` / `add-network` → `set-group` (add to block group used by a Drop rule) → `publish` → `install-policy`; or `add-threat-indicator` | No MCP tool; script `block-ip` |
| `fw.change_rule` | C | API `set-access-rule` → `publish` → `install-policy` | Manual or SmartConsole recommended |
| `case.*` | — | not provided | Use the ticketing integration |

## Tier C/D actions the servers expose (gate or deny)

- `@chkp/harmony-email-mcp`: `action_quarantine`, `action_quarantine_batch`, `action_restore`,
  `action_restore_batch`, `action_deny_restore`, `action_deny_restore_batch` (tier C/D),
  `report_misclassification` (R*). Annotated `readOnlyHint: false` / `destructiveHint: true` in source.
- `@chkp/checkpoint-waf-mcp`: `manage_objects`, `publish_and_enforce`, `call_waf_api` (tier C; deny unless WAF changes are in scope).
- `@chkp/threat-emulation-mcp`: `upload_file` (tier E, data leaves the tenant).
- `@chkp/cloud-firewall-mcp`: creates cloud deployments "with approval" (tier C/D; do not enable for SOC agents).
- `@chkp/quantum-gw-cli-mcp`: read-only diagnostics, but it runs commands on gateways; enable only for N3 troubleshooting.
- Management / Logs / Threat-Prevention / HTTPS-Inspection servers: no write tools found in source (2026-12).

## Gotchas

- **Publish and install:** a Management API change is invisible to gateways until `publish` and then
  `install-policy` (an async task; poll `show-task`). Always `discard` an unpublished session you abandon.
- **Sessions and locks:** each login opens a session that can hold object locks; always `logout`. Read-only
  logins (`"read-only": true`) avoid locks.
- **Logs:** `show-logs` returns at most 100 logs per page (`max-logs-per-request` 1–100); page with `query-id`.
  Retention depends on the log server's disk and indexing.
- **MDS:** calls run in a domain; pass `domain` at login (or `MANAGEMENT_DOMAIN`).
- **Smart-1 Cloud:** use the tenant's "Web-API" URL (Settings → API & SmartConsole) instead of a host.
- **Self-signed certificates** are common on on-prem management; pin the fingerprint or use a CA-issued cert
  rather than disabling TLS verification.
- **Rate limits:** not publicly documented for the Management API (`TODO-verify`); the API serialises writes per
  session. The script backs off on HTTP 429/503 anyway.
- **Versions:** URL may include an API version (`/web_api/v1.9/<command>`); unversioned uses the server's latest.
