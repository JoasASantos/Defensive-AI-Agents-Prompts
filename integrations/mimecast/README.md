# Mimecast Email Security (API 2.0): integration pack

Status: `mcp-community` (WYRE-AI `mimecast-mcp`) + `api` (Mimecast API 2.0, documented and scripted)

## Products covered
- **Mimecast Email Security, Cloud Gateway (CG)**: Targeted Threat Protection (TTP) URL Protection, Attachment
  Protection and Impersonation Protection logs; message tracking (Message Finder, formerly Track and Trace);
  remediation incidents; managed senders (permit/block); hold queue; audit events; SIEM batch event stream.
- **Mimecast Incydr** (insider risk / data movement) has its **own** Mimecast-hosted MCP server; it is a different
  product and is out of scope for this pack (see https://mimecastsupport.zendesk.com/hc/en-us/articles/46837183313299, `TODO-verify` details).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `mimecast-mcp` (npm `@wyre-ai/mimecast-mcp`) | community (maintainer: WYRE-AI / WYRE Technology, MSP-focused; ~1 star, active Dec 2026, Apache-2.0) | https://github.com/WYRE-AI/mimecast-mcp | stdio (default) or Streamable HTTP (`MCP_TRANSPORT=http`, requires `CONDUIT_S2S_SECRET`) | API 2.0 OAuth client credentials (`MIMECAST_CLIENT_ID`, `MIMECAST_CLIENT_SECRET`), `MIMECAST_REGION` label | 2026-12 |
| Official Mimecast Email Security MCP server | none-known | Only the Incydr MCP server is vendor-published | n/a | n/a | 2026-12 |
| AnythingMCP hosted Mimecast connector | community (hosted third-party SaaS) | https://anythingmcp.com/guides/mimecast-to-mcp | http (hosted) | `TODO-verify` | 2026-12 |

> **Community server warning.** Review the code, pin a version (`npx -y @wyre-ai/mimecast-mcp@<version>`) or the
> signed image digest, and give its API application read-only permissions. The server calls Mimecast through the
> maintainer's own SDK (`@wyre-technology/node-mimecast`); several paths it uses (`/api/gateway/hold-message`,
> `/api/gateway/release-message`, `/api/gateway/get-queue-stats`, `/api/ttp/remediation/get-incidents`) do **not**
> match the endpoint names in Mimecast's public reference (`/api/gateway/hold-release`, `/api/ttp/remediation/find-incidents`).
> Expect some tools to fail until verified. Hosted connectors send your API credentials to a third party: avoid for production tenants.

Tool names copied from `src/domains/*.ts` (checked 2026-12). The server uses a navigate pattern
(`mimecast_navigate` first). List tools on your version with `/mcp` or `tools/list`.

| Tool | Purpose | Tier |
|---|---|---|
| `mimecast_navigate`, `mimecast_status` | Domain selection, connectivity | R |
| `mimecast_find_message` | Message search (sender, recipient, status, keyword) | R |
| `mimecast_get_message_info` | Message detail by Mimecast message ID | R |
| `mimecast_get_ttp_logs` | TTP URL / attachment / impersonation logs | R |
| `mimecast_get_threat_incidents` | Remediation incidents | R |
| `mimecast_get_audit_events` | Admin audit events | R |
| `mimecast_get_queue_status` | Delivery queue statistics | R |
| `mimecast_hold_message` | Place a message on hold | **C** |
| `mimecast_release_message` | Release a held message to the recipient | **C** |

## Setup

Create an **API 2.0 application** in the Mimecast Administration Console (Integrations → API and Platform
Integrations → API 2.0 / "Your application integrations"; product scope for TTP logs: "Threats, Security Events and
Data for CG"). Assign it a **custom role** with only the permissions below. Client ID and secret go to your secret manager.

### Claude Code
```bash
claude mcp add mimecast \
  -e MIMECAST_CLIENT_ID="$MIMECAST_CLIENT_ID" \
  -e MIMECAST_CLIENT_SECRET="$MIMECAST_CLIENT_SECRET" \
  -e MIMECAST_REGION=us \
  -- npx -y @wyre-ai/mimecast-mcp
```
or merge `mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "mimecast": {
      "type": "local",
      "command": ["npx", "-y", "@wyre-ai/mimecast-mcp"],
      "environment": {
        "MIMECAST_CLIENT_ID": "{env:MIMECAST_CLIENT_ID}",
        "MIMECAST_CLIENT_SECRET": "{env:MIMECAST_CLIENT_SECRET}",
        "MIMECAST_REGION": "us"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.mimecast]
command = "npx"
args = ["-y", "@wyre-ai/mimecast-mcp"]
env = { MIMECAST_REGION = "us" }
env_vars = ["MIMECAST_CLIENT_ID", "MIMECAST_CLIENT_SECRET"]
disabled_tools = ["mimecast_hold_message", "mimecast_release_message"]
```

### API script (no MCP)
```bash
export MIMECAST_CLIENT_ID=... MIMECAST_CLIENT_SECRET=...
python3 skills/vendors/mimecast/scripts/mimecast_api.py url-logs --since 24h --scan-result malicious
```

## Least privilege (API 2.0 role permissions)

| Profile | Permissions (custom role) | Used for |
|---|---|---|
| Read (R/E) | Monitoring → URL Protection: Read; Monitoring → Attachment Protection: Read; Monitoring → Impersonation Protection: Read; Security Events and Data Retrieval → Threat and Security Events (SIEM): Read; Message Tracking / Track and Trace: Read (`TODO-verify` exact label); Logs → Audit: Read (`TODO-verify`); Threat Remediation: Read (`TODO-verify`) | All read subcommands and MCP read tools |
| Response (C/D), **separate app** | Gateway → Managed Senders: Edit (`TODO-verify` label); Threat Remediation: Edit; Gateway → Held messages: Edit (`TODO-verify`) | `email.block_sender`, `email.purge` (remediation incident), hold/release |

Permission labels for the first four read rows are confirmed by vendor integration guides (Rapid7 InsightIDR, FortiSIEM);
the rest must be checked in your console.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `email.search` | R | `mimecast_find_message`; API `POST /api/message-finder/search` | 30 days of tracking history |
| `email.get_message` | R | `mimecast_get_message_info`; API `POST /api/message-finder/get-message-info` (`TODO-verify` body) | Headers, routing, delivery status; not the body |
| `proxy.logs` | R | `mimecast_get_ttp_logs` (url); API `POST /api/ttp/url/get-logs` | URL Protection clicks: who clicked what, verdict, action |
| `sandbox.submit` | E | `manual` | Attachment Protection sandboxes automatically; read results via `POST /api/ttp/attachment/get-logs` |
| `ti.reports` | R | API `POST /api/ttp/impersonation/get-logs`, `POST /api/ttp/attachment/get-logs` | Impersonation hits and attachment sandbox verdicts |
| `siem.search` | R | API `GET /siem/v1/batch/events/cg` (`TODO-verify` params) | Batch SIEM files; usually ingested by the SIEM rather than queried live |
| `idp.audit_logs` | R | `mimecast_get_audit_events`; API `POST /api/audit/get-audit-events` (`TODO-verify`) | Mimecast admin changes (policy, permitted senders) |
| `case.search` | R | `mimecast_get_threat_incidents`; API `POST /api/ttp/remediation/find-incidents` | Remediation incidents |
| `email.block_sender` | C | API `POST /api/managedsender/permit-or-block-sender` (`action: block`) | Per-recipient managed sender entry; org-wide blocks use a Blocked Senders policy (`manual`) |
| `email.purge` | D | API `POST /api/ttp/remediation/create` | Remediation incident removes messages from mailboxes by hash, URL or message ID |

## Tier C/D actions to gate or deny
| Exposed by | Action | Tier |
|---|---|---|
| MCP `mimecast_release_message` | Delivers a held message (possible malware) to the user | C |
| MCP `mimecast_hold_message` | Holds mail flow for a message | C |
| API (script `block-sender`) | Managed sender block | C |
| API `/api/ttp/remediation/create` (not in script) | Mailbox remediation (purge) | D |

## Gotchas
- **Single API 2.0 host**: `https://api.services.mimecast.com` (global, nearest instance with failover). Data-residency
  hosts: `uk-api.services.mimecast.com`, `us-api.services.mimecast.com`. The old regional API 1.0 hosts
  (`eu-api.mimecast.com`, ...) use HMAC signing, not OAuth, and do not accept API 2.0 tokens.
- Token: `POST /oauth/token` with `grant_type=client_credentials`; tokens expire (`expires_in`, about 30 minutes):
  refresh rather than re-auth per call.
- Request/response envelope: `{"meta": {"pagination": {"pageSize", "pageToken"}}, "data": [ {...} ]}` →
  `{"meta": {"status", "pagination": {"next"}}, "data": [...], "fail": [...]}`. **Always check `fail`**: HTTP 200 can
  still carry errors.
- Rate limits are per endpoint and returned as HTTP 429 with a retry hint header (`X-RateLimit-Reset` in API 1.0
  docs; `TODO-verify` for 2.0). The script honours `Retry-After` / `X-RateLimit-Reset`.
- Message Finder keeps about 30 days. TTP logs retention `TODO-verify` (commonly 30 days via API).
- Times are ISO 8601 with offset (`2026-12-01T00:00:00+0000`).

Sources (checked 2026-12): https://developer.services.mimecast.com/api-overview (developer portal, JS-rendered),
https://docs.rapid7.com/insightidr/mimecast/ , https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/mimecast-mail-v2 ,
https://github.com/WYRE-AI/mimecast-mcp
