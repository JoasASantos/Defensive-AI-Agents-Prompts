# Proofpoint (TAP, TRAP, Isolation): integration pack

Status: `mcp-community` (WYRE-AI `proofpoint-mcp`) + `api` (TAP v2 REST API, documented and scripted)

## Products covered
- **Targeted Attack Protection (TAP)**: SIEM API (messages delivered/blocked, clicks permitted/blocked), Forensics,
  Campaign, Threat, People (Very Attacked People, top clickers) and URL Decoder APIs. Fully documented in
  `skills/vendors/proofpoint/references/api.md`.
- **Threat Response / Threat Response Auto-Pull (TRAP)**: incidents, auto-pull (message quarantine from mailboxes),
  lists. The API guide moved behind the Proofpoint community login (`ptr-docs.proofpoint.com` redirects there),
  so endpoints are `TODO-verify`. Use the console or a SOAR connector you have validated.
- **Proofpoint Isolation** (browser/email isolation): no public API reference found; `manual` (console reports) `TODO-verify`.
- **Proofpoint Essentials** (SMB): the community MCP server also wraps Essentials APIs (quarantine, smart search, policy).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `proofpoint-mcp` (npm `@wyre-ai/proofpoint-mcp`) | community (maintainer: WYRE-AI / WYRE Technology, MSP-focused; ~6 stars, active Dec 2026, Apache-2.0) | https://github.com/WYRE-AI/proofpoint-mcp | stdio (default) or Streamable HTTP (`MCP_TRANSPORT=http`, requires `CONDUIT_S2S_SECRET` HMAC header) | TAP service principal + secret (`PROOFPOINT_SERVICE_PRINCIPAL`, `PROOFPOINT_SERVICE_SECRET`); optional `PROOFPOINT_BASE_URL` (default `https://tap-api-v2.proofpoint.com`) | 2026-12 |
| Official Proofpoint MCP server | none-known | Proofpoint "AI MCP Security" is a product that *governs* MCP traffic, not a TAP connector | n/a | n/a | 2026-12 |

> **Community server warning.** Review the code before use, pin a version (`npx -y @wyre-ai/proofpoint-mcp@<version>`)
> or a container digest (the README documents cosign verification of `ghcr.io/wyre-ai/proofpoint-mcp`), and run it
> with a read-only TAP service credential. The registry listings also show a `@wyre-technology/...` package scope; use
> the one the GitHub README names.

The server uses a "navigate" pattern: `proofpoint_navigate` selects a domain, then domain tools appear. Tool names
below were copied from the server source (`src/domains/*.ts`, checked 2026-12). List them on your version with `/mcp`
in Claude Code or a `tools/list` call.

| Domain | Tools |
|---|---|
| Navigation / meta | `proofpoint_navigate`, `proofpoint_status`, `proofpoint_list_categories`, `proofpoint_list_category_tools`, `proofpoint_execute_tool`, `proofpoint_router` |
| TAP | `proofpoint_tap_get_all_threats`, `proofpoint_tap_get_messages_delivered`, `proofpoint_tap_get_messages_blocked`, `proofpoint_tap_get_clicks_permitted`, `proofpoint_tap_get_clicks_blocked` |
| Threat intel | `proofpoint_threat_get_by_id`, `proofpoint_threat_get_campaign`, `proofpoint_threat_list_families`, `proofpoint_threat_get_iocs` |
| Forensics | `proofpoint_forensics_get_threat`, `proofpoint_forensics_get_campaign`, `proofpoint_forensics_search_messages`, `proofpoint_forensics_pull_messages` |
| People | `proofpoint_people_get_vap`, `proofpoint_people_get_top_clickers`, `proofpoint_people_get_user_risk` |
| URL defense | `proofpoint_url_decode`, `proofpoint_url_analyze` |
| Smart search (Essentials) | `proofpoint_smart_search_trace`, `proofpoint_smart_search_get_message`, `proofpoint_smart_search_get_headers` |
| Quarantine (Essentials) | `proofpoint_quarantine_list`, `proofpoint_quarantine_search`, `proofpoint_quarantine_release`, `proofpoint_quarantine_delete` |
| Events / reports | `proofpoint_events_list`, `proofpoint_events_get_details`, `proofpoint_events_get_stats`, `proofpoint_reports_org_summary`, `proofpoint_reports_threat_summary`, `proofpoint_reports_mail_flow`, `proofpoint_reports_executive_summary` |
| DLP / policy | `proofpoint_dlp_list_incidents`, `proofpoint_dlp_get_incident`, `proofpoint_dlp_list_encrypted`, `proofpoint_policy_list`, `proofpoint_policy_get`, `proofpoint_policy_list_routes` |

Which TAP or Essentials endpoint each wrapper calls is defined by the community code, not by Proofpoint; for TAP,
cross-check results against the documented API (`references/api.md`).

## Setup

Create a TAP **service credential** (TAP Dashboard → Settings → Connected Applications → Create New Credential).
TAP credentials are read-only by design. Store principal and secret in your secret manager.

### Claude Code
```bash
claude mcp add proofpoint \
  -e PROOFPOINT_SERVICE_PRINCIPAL="$PROOFPOINT_SERVICE_PRINCIPAL" \
  -e PROOFPOINT_SERVICE_SECRET="$PROOFPOINT_SERVICE_SECRET" \
  -- npx -y @wyre-ai/proofpoint-mcp
```
or merge `mcp.json` into the project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "proofpoint": {
      "type": "local",
      "command": ["npx", "-y", "@wyre-ai/proofpoint-mcp"],
      "environment": {
        "PROOFPOINT_SERVICE_PRINCIPAL": "{env:PROOFPOINT_SERVICE_PRINCIPAL}",
        "PROOFPOINT_SERVICE_SECRET": "{env:PROOFPOINT_SERVICE_SECRET}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.proofpoint]
command = "npx"
args = ["-y", "@wyre-ai/proofpoint-mcp"]
env_vars = ["PROOFPOINT_SERVICE_PRINCIPAL", "PROOFPOINT_SERVICE_SECRET"]
disabled_tools = ["proofpoint_quarantine_delete", "proofpoint_forensics_pull_messages", "proofpoint_quarantine_release", "proofpoint_execute_tool", "proofpoint_router"]
```
(`env_vars` whitelists variables from your shell; do not write secret values into `config.toml`. `disabled_tools`
removes the tier C/D tools listed below.)

### API script (no MCP)
```bash
export PROOFPOINT_SERVICE_PRINCIPAL=... PROOFPOINT_SERVICE_SECRET=...
python3 skills/vendors/proofpoint/scripts/proofpoint_api.py siem --kind clicks-permitted --since 6h
```

## Least privilege

| Profile | Credential | Notes |
|---|---|---|
| Read (tiers R/E) | TAP service principal/secret | TAP API is read-only; the same credential covers SIEM, Forensics, Campaign, Threat, People, URL Decoder |
| Response (tiers C/D) | **Separate** TRAP API key and/or Essentials admin credential | Auto-pull (purge), quarantine release/delete, sender blocks. Keep these out of the read agent's environment |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `email.search` | R | `proofpoint_tap_get_messages_delivered`, `proofpoint_tap_get_messages_blocked`, `proofpoint_tap_get_all_threats`; API `GET /v2/siem/messages/delivered` etc. | TAP only returns **threat-related** messages, max 1 h per call, 7 d lookback. Full message trace needs PPS/PoD smart search or Essentials `proofpoint_smart_search_trace` |
| `email.get_message` | R | `proofpoint_smart_search_get_message`, `proofpoint_smart_search_get_headers` (Essentials); TAP SIEM event fields | TAP events carry headers subset (`headerFrom`, `replyToAddress`, `messageID`, `QID`, `GUID`, threats, attachments hashes) |
| `proxy.logs` | R | `proofpoint_tap_get_clicks_permitted`, `proofpoint_tap_get_clicks_blocked`; API `GET /v2/siem/clicks/*` | URL Defense click events (user, clickIP, url, time); best available "who clicked" source |
| `ti.reports` | R | `proofpoint_forensics_get_threat`, `proofpoint_forensics_get_campaign`, `proofpoint_threat_get_campaign`; API `/v2/forensics`, `/v2/campaign/{id}` | Sandbox forensics and campaign attribution |
| `ti.lookup` | E | `proofpoint_threat_get_by_id`, `proofpoint_url_decode`; API `/v2/threat/summary/{id}`, `POST /v2/url/decode` | Threat ID lookups stay inside your Proofpoint tenant |
| `user.lookup` | R | `proofpoint_people_get_vap`, `proofpoint_people_get_top_clickers`; API `/v2/people/vap`, `/v2/people/top-clickers` | Attack index / VAP context, not HR data |
| `dlp.incidents` | R | `proofpoint_dlp_list_incidents`, `proofpoint_dlp_get_incident` | Essentials-scope wrappers in the community server; `TODO-verify` against your product |
| `email.purge` | D | TRAP auto-pull (console or TRAP API `TODO-verify`); MCP `proofpoint_forensics_pull_messages` `TODO-verify` what it calls | Always human-approved |
| `email.block_sender` | C | `manual` (PPS/PoD sender block list or Essentials policy) `TODO-verify` API | No documented TAP endpoint |
| `case.search` / `case.get` | R | TRAP incidents API `TODO-verify` | Docs behind community login |

## Tier C/D tools the MCP server exposes (gate or deny)

| Tool | Tier | Why |
|---|---|---|
| `proofpoint_quarantine_release` | C | Delivers a held (possibly malicious) message to a user |
| `proofpoint_quarantine_delete` | D | Permanently removes quarantined mail (evidence loss) |
| `proofpoint_forensics_pull_messages` | D | Name indicates mailbox pull/purge; `TODO-verify` behaviour, treat as `email.purge` |
| `proofpoint_execute_tool`, `proofpoint_router` | C (gate) | Generic dispatchers that can call any tool above, which bypasses per-tool allow lists |

Claude Code example (`.claude/settings.json`):
```json
{ "permissions": { "deny": [
  "mcp__proofpoint__proofpoint_quarantine_delete",
  "mcp__proofpoint__proofpoint_forensics_pull_messages",
  "mcp__proofpoint__proofpoint_quarantine_release",
  "mcp__proofpoint__proofpoint_execute_tool",
  "mcp__proofpoint__proofpoint_router"
] } }
```

## Gotchas
- **SIEM API window**: one call covers 30 s to 1 h, data goes back 7 days, and there is **no paging**. Walk long
  ranges hour by hour (the script does this).
- **Rate limits (rolling 24 h)**: SIEM `clicks/permitted` 1,800/day and all other SIEM endpoints 1,800/day (separate
  pool); Forensics by `threatId` 50/day **per threat**; Campaign `/ids` 50/day; People endpoints 50/day each;
  URL Decoder 1,800/day; Threat summary and Campaign details unthrottled. A 429 lasts until the oldest call ages out:
  back off, do not retry in a loop.
- Default SIEM `threatStatus` returns `active` and `cleared`, not `falsePositive`. Ask for `falsePositive` explicitly.
- `format=JSON` must be set or you receive syslog text.
- TAP timestamps are UTC ISO 8601.
- PPS/PoD (on-premises or hosted Protection Server) message logs are a different API (`TODO-verify`); most SOCs read
  them from the SIEM instead.

Sources (checked 2026-12): https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation ,
https://github.com/WYRE-AI/proofpoint-mcp
