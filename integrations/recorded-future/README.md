# Recorded Future integration pack

Status: `mcp-official` (remote, OAuth)

## Products covered
- **Recorded Future Intelligence Cloud**: entity enrichment (IP, domain, hash, URL, vulnerability, malware,
  company) with Risk Scores and evidence, risk lists, classic Alerts (v3), Playbook Alerts (domain abuse,
  vulnerability, identity exposure, code-repo leakage, third-party risk …), Lists (watch lists),
  SOAR batch enrichment/triage, Identity Intelligence (credential exposures), analyst notes.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Recorded Future MCP (remote) | official | Endpoint `https://mcp.recordedfuture.com/mcp`; setup https://support.recordedfuture.com/hc/en-us/articles/52470642765587-Connecting-to-Recorded-Future-MCP ; announcement https://www.recordedfuture.com/blog/mcp-intelligence-layer | remote HTTP (exact transport not named in the docs: TODO-verify) | OAuth 2.0: user sign-in (SSO) or integration user with client ID/secret | 2026-12 |
| Third-party bundles (e.g. MCPBundles) | commercial proxy | https://www.mcpbundles.com/skills/recordedfuture-mcp | HTTP | their own keys | 2026-12 |

No open-source code for the official server: it is hosted by Recorded Future. RF says it exposes **80+ tools**
(threat actor profiles, Risk Scores, ransomware metadata, malware sandbox data, dark web intelligence, graph
crawling) including **write tools**: update Watch Lists, author Analyst Notes. Exact tool names are in the RF Support
article "Recorded Future MCP: Available Tools" (login required): **TODO-verify** with `/mcp` or `tools/list`.
Availability: subscriptions with unlimited integration users; an enterprise admin may have to enable it.

## Setup

### Claude Code
```bash
claude mcp add --transport http recorded-future https://mcp.recordedfuture.com/mcp
# then /mcp → authenticate (browser OAuth)
```
Claude Enterprise/Team: an owner adds it under **Admin settings > Connectors > Add custom connector**; each user then
connects and authenticates individually (tools run with that user's RF permissions).

### OpenCode (`opencode.json`)
```json
{ "mcp": { "recorded-future": { "type": "remote", "url": "https://mcp.recordedfuture.com/mcp", "enabled": true } } }
```
(OpenCode starts the OAuth flow on first use for servers that require it; TODO-verify for your version.)

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.recorded-future]
url = "https://mcp.recordedfuture.com/mcp"
# then: codex mcp login recorded-future   (OAuth; TODO-verify for your Codex version)
```

## Least privilege
- **MCP (OAuth):** each analyst authenticates as themselves. For automation, use a dedicated **integration user**
  (client ID/secret) whose RF role grants only the modules the SOC needs (Threat Intelligence, Vulnerability,
  Identity…). Disable or deny the write tools for the agent (below).
- **API (`X-RFToken`):** request a token per integration from RF support / the Integration Center, limited to the
  required APIs (Connect/Enrichment, Alerts, Playbook Alerts, SOAR, Identity, Lists). Use a separate token for Lists
  writes; keep it outside the agent's default environment.
- Identity Intelligence returns credentials data: restrict to the IR/identity team and never print passwords.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` | E | MCP TODO-verify; API `GET /v2/ip/{id}`, `/v2/domain/{id}`, `/v2/hash/{id}`, `/v2/url/{id}`; batch `POST /soar/v3/enrichment` | IDs: `ip:1.2.3.4`, `idn:example.com`, `hash:<value>`, `url:<encoded URL>` |
| `vuln.intel` | E | MCP TODO-verify; API `GET /v2/vulnerability/{id}` | Exploitation evidence, risk rules, linked malware/actors |
| `ti.reports` | R | MCP TODO-verify (actor profiles, analyst notes); API `GET /alert/v3`, `GET /alert/v3/{id}`, `POST /playbook-alert/search` | Your organisation's alerts and Playbook Alerts |
| `user.lookup` (credential exposure context) | R | MCP TODO-verify; API `POST /identity/credentials/search`, `POST /identity/detections` | Not HR data |
| (no contract name) alert status update | R* | API `POST /alert/v2/update` (classic alerts; also served as `/v2/alert/update`), `PUT /playbook-alert/common/{id}` | Status, assignee, note |
| (no contract name) watch list add/remove | R* / C | MCP watch-list tools; API `POST /list/{listId}/entity/add`, `/entity/remove` | C if that list drives blocking |
| `fw.block_indicator` | C | manual | RF risk lists feed controls through their own integrations |

## Tier C/D and write tools exposed (gate or deny)
| Tool / endpoint | Effect | Policy |
|---|---|---|
| Watch List update tools (MCP; names TODO-verify), `/list/{id}/entity/add|remove` | Changes what RF monitors and alerts on; some lists feed SIEM/firewall integrations | ask every time |
| Analyst Note authoring (MCP; names TODO-verify) | Publishes text to the RF portal visible to your org (or wider) | ask; check TLP and no internal data |
| Playbook Alert / Alert update | Status/assignee/notes | R*: allowed with a recorded reason |
| Malicious Sites "create" playbook alert, case delete (`/cases` APIs) | Creates or deletes RF records | deny for the agent |

## Gotchas
- Entity IDs are typed: `ip:`, `idn:` (domains), `hash:`, `url:` (URL-encode the whole ID in the path). Vulnerabilities and
  malware use opaque IDs; the API also accepts CVE IDs for vulnerability lookups (TODO-verify per field set).
- Always pass `fields=` (e.g. `entity,risk,aiInsights,links,intelCard`): default responses are minimal.
  `GET /v2/<type>/fields` lists valid fields.
- Risk Score 0–99: 0 none, 5–24 unusual, 25–64 suspicious, 65–89 malicious, 90–99 very malicious. URL scores run lower.
- Classic alert search/fetch v1/v2 endpoints are deprecated: use `/alert/v3` (`limit + from` ≤ 1,000; `triggered` takes a range such as `[2026-12-01,2026-12-20]`). Status updates still use `/alert/v2/update`.
- Playbook Alert search: `from` is deprecated; paginate with `offset` / `next_offset`; `from + limit` ≤ 10,000.
- SOAR enrichment: max 1,000 IOCs per call across all types.
- Rate limits are per token and contract (TODO-verify with RF); the script backs off on HTTP 429.
- Lookups are tier E: values are sent to Recorded Future. Ask first for internal hostnames, employee emails and
  non-public URLs.
