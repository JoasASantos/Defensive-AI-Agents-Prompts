# Free OSINT intel APIs: urlscan.io + AbuseIPDB + abuse.ch (URLhaus, MalwareBazaar, ThreatFox)

Status: `mcp-official` (AbuseIPDB, beta) · `mcp-community` (urlscan.io, abuse.ch) · `api`

## Products covered
| Service | What blue teams use it for | Key |
|---|---|---|
| **urlscan.io** | URL/domain sandbox (screenshot, DOM, requests, redirects), search of historical scans, brand/phishing verdicts | Free account key (`URLSCAN_API_KEY`); Pro for more data sources |
| **AbuseIPDB** | Crowd-sourced IP abuse reputation (confidence score, reports, categories, ISP, usage type, Tor) | Free key (`ABUSEIPDB_API_KEY`) |
| **URLhaus** (abuse.ch) | Malware distribution URLs and hosts, payloads | abuse.ch Auth-Key (`ABUSECH_AUTH_KEY`, free) |
| **MalwareBazaar** (abuse.ch) | Malware sample metadata by hash, tag, signature, imphash, TLSH, YARA | same Auth-Key |
| **ThreatFox** (abuse.ch) | IOCs (IP:port, domains, URLs, hashes) tied to malware families and C2 | same Auth-Key |

All abuse.ch APIs require the `Auth-Key` header (free key from https://auth.abuse.ch/). Commercial use of the
community APIs may require the paid abuse.ch subscription: read the fair-use terms.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| AbuseIPDB MCP (`mcp-server-abuseipdb`) | official (AbuseIPDB org, **beta**, MIT) | https://github.com/AbuseIPDB/abuseipdb-mcp | stdio (`uvx mcp-server-abuseipdb`) | `ABUSEIPDB_API_KEY` | 2026-12 |
| mcp-threatintel (`mcp-threatintel-server`) | community (aplaceforallmystuff, ~11 stars, MIT) | https://github.com/aplaceforallmystuff/mcp-threatintel | stdio (`npx -y mcp-threatintel-server`) | `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY`, optional `OTX_API_KEY`, `GREYNOISE_API_KEY` | 2026-12 |
| abusech-mcp | community (lokallost, Python) | https://github.com/lokallost/abusech-mcp | stdio | abuse.ch key | 2026-12 (tools TODO-verify) |
| urlscan-mcp | community (Moussa93x) | https://github.com/Moussa93x/urlscan-mcp | stdio | `URLSCAN_API_KEY` (TODO-verify var name) | 2026-12 (tools TODO-verify) |
| @pipeworx/mcp-urlscan-io | community (pipeworx-io, 0 stars) | https://github.com/pipeworx-io/mcp-urlscan-io | stdio bridge to a **third-party hosted gateway** | Pipeworx key | 2026-12 — **not recommended**: every IOC transits a third party |

No official urlscan.io or abuse.ch MCP server was found (2026-12).

> **Community servers:** review the code, pin a version or commit, run with dedicated free-tier keys. Any server that
> proxies through a hosted gateway sends your indicators to that operator: do not use it for non-public IOCs.

### Tool names (copied from the server READMEs)
- **AbuseIPDB official:** `check_ip`, `bulk_check` (read-only). `check_block` and `report_ip` are announced as "coming next";
  write tools stay disabled unless `ABUSEIPDB_ENABLE_WRITE_TOOLS=true` (keep it `false`).
  Other env vars: `ABUSEIPDB_ALLOW_PRIVATE` (default `false`, keep it), `ABUSEIPDB_REQUEST_TIMEOUT`, `ABUSEIPDB_MAX_BULK_IPS`.
- **mcp-threatintel:** `threatintel_status`, `threatintel_lookup_ip`, `threatintel_lookup_domain`, `threatintel_lookup_hash`,
  `threatintel_lookup_url`, `abuseipdb_check`, `otx_get_pulses`, `otx_search_pulses`, `greynoise_ip`, `urlhaus_lookup`,
  `urlhaus_recent`, `malwarebazaar_hash`, `malwarebazaar_recent`, `malwarebazaar_tag`, `threatfox_iocs`, `threatfox_search`,
  `feodo_tracker`.
- **urlscan.io:** no server with confirmed tool names that we recommend → use the script (`urlscan-search`, `urlscan-result`,
  `urlscan-submit`) or `tool: TODO-verify` after you vet a server (`/mcp` lists the tools).

## Setup

```bash
export URLSCAN_API_KEY=...
export ABUSEIPDB_API_KEY=...
export ABUSECH_AUTH_KEY=...
```

### Claude Code
```bash
claude mcp add --transport stdio --env ABUSEIPDB_API_KEY=${ABUSEIPDB_API_KEY} abuseipdb -- uvx mcp-server-abuseipdb
claude mcp add --transport stdio --env ABUSECH_AUTH_KEY=${ABUSECH_AUTH_KEY} --env ABUSEIPDB_API_KEY=${ABUSEIPDB_API_KEY} \
  threatintel -- npx -y mcp-threatintel-server
```
Or merge `integrations/urlscan-abuseipdb/mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "abuseipdb": {
      "type": "local",
      "command": ["uvx", "mcp-server-abuseipdb"],
      "environment": { "ABUSEIPDB_API_KEY": "{env:ABUSEIPDB_API_KEY}" }
    },
    "threatintel": {
      "type": "local",
      "command": ["npx", "-y", "mcp-threatintel-server"],
      "environment": { "ABUSECH_AUTH_KEY": "{env:ABUSECH_AUTH_KEY}", "ABUSEIPDB_API_KEY": "{env:ABUSEIPDB_API_KEY}" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.abuseipdb]
command = "uvx"
args = ["mcp-server-abuseipdb"]
env_vars = ["ABUSEIPDB_API_KEY"]      # pass-through from the launching shell (TODO-verify for your Codex version)

[mcp_servers.threatintel]
command = "npx"
args = ["-y", "mcp-threatintel-server"]
env_vars = ["ABUSECH_AUTH_KEY", "ABUSEIPDB_API_KEY"]
```

## Least privilege
These services have no scopes: a key is all-or-nothing for the account. So:
- Use **dedicated free-tier accounts** for the agent (one per service), separate from the analysts' accounts used for
  reporting/submitting.
- AbuseIPDB: keep `ABUSEIPDB_ENABLE_WRITE_TOOLS=false`; reporting an IP (`POST /report`) is a human action.
- abuse.ch: the agent key only queries; submissions to ThreatFox/MalwareBazaar/URLhaus are human actions.
- urlscan.io: set the account's **default scan visibility to `private` or `unlisted`** in account settings, and pass
  `visibility` explicitly on every submission.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` (IP) | E | `check_ip`, `bulk_check` (AbuseIPDB official); `abuseipdb_check`, `threatintel_lookup_ip`; API `GET /api/v2/check` | Score is crowd-sourced; check `isWhitelisted`, `usageType`, `totalReports`, `lastReportedAt` |
| `ti.lookup` (URL/domain/host) | E | `urlhaus_lookup`, `threatfox_search`, `threatintel_lookup_url`, `threatintel_lookup_domain`; API URLhaus `/url/`, `/host/`; ThreatFox `search_ioc`; urlscan `GET /api/v1/search` | Search historical urlscan results **before** submitting a new scan |
| `ti.lookup` (hash) | E | `malwarebazaar_hash`, `threatintel_lookup_hash`, `threatfox_search`; API MalwareBazaar `get_info`, URLhaus `/payload/` | Hash lookups only; never upload files from here |
| `sandbox.submit` (URL) | E | API urlscan `POST /api/v1/scan` with `visibility` = `private`/`unlisted`; MCP: TODO-verify | **Ask first** if the URL may contain tokens, emails or internal names; public scans are visible to everyone |
| `ti.reports` | R | `threatfox_iocs`, `urlhaus_recent`, `malwarebazaar_recent`, `malwarebazaar_tag`, `feodo_tracker`; API ThreatFox `malwareinfo`/`taginfo`, MalwareBazaar `get_taginfo`/`get_siginfo` | Feed-style context on a family or campaign |
| `fw.block_indicator` | C | not provided | Blocking happens in your firewall/EDR pack after approval; AbuseIPDB `/blacklist` is a source list, not a block |

## State-changing / outward-facing actions to gate or deny
| Action | Where | Rule |
|---|---|---|
| Submit a urlscan scan (`POST /api/v1/scan`) | API, some MCP servers (`submit`) | Tier E, ask first for non-public URLs; never `public` for customer/internal URLs |
| Change urlscan scan visibility | `PUT/DELETE /api/v1/result/{id}/visibility/` (Pro) | Human only |
| Report an IP to AbuseIPDB | `POST /api/v2/report`, `POST /api/v2/bulk-report`, MCP `report_ip` (future, behind `ABUSEIPDB_ENABLE_WRITE_TOOLS`) | Human only: publishes data about third parties |
| Clear an IP's reports | `DELETE /api/v2/clear-address` | Human only |
| Submit IOCs / samples to abuse.ch | ThreatFox `submit_ioc`, `delete_ioc`; MalwareBazaar upload; URLhaus submission | Human only: TLP and sharing rules apply |
| Download samples | URLhaus `/download/<sha256>` (unprotected ZIP), MalwareBazaar `get_file` | Deny for agents; only in an isolated malware lab |

## Gotchas
- **AbuseIPDB daily limits (free tier):** check 1,000, reports 100, blacklist 5, check-block 100. Headers
  `X-RateLimit-Limit/Remaining/Reset`; HTTP 429 with `Retry-After` (seconds) until midnight UTC reset.
- **urlscan.io:** fixed-window per-minute/hour/day quotas per action (search, public/unlisted/private scans, result);
  HTTP 429 when exceeded; headers `X-Rate-Limit-*`; current quotas at `GET /api/v1/quotas`. Only HTTP 200s count.
  The result endpoint returns **404 while the scan is still running**: wait ≥10 s, then poll every 2 s with a timeout.
  Search `total` is capped at 10,000; paginate with `search_after` and stop when fewer than `size` results return.
  Free users may only search recent history (`search_date_limit_days` in the response).
- **ThreatFox:** `get_iocs` covers at most 7 days; IOCs older than 6 months are expired and not returned.
- **abuse.ch APIs** are POST (URLhaus and MalwareBazaar form-encoded; ThreatFox JSON body).
- **Benign infrastructure:** URLhaus/ThreatFox entries often sit on shared hosting or abused legitimate services
  (GitHub, Discord CDN, Google Drive). A hit on the **host** does not convict the whole domain.
