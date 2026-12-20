# Rapid7 InsightVM / Nexpose integration pack

Status: `mcp-official` (Rapid7 Bulk Export MCP server, open source) plus community servers. Checked: 2026-12.

Vendor operating skill: `skills/vendors/rapid7-insightvm/SKILL.md`. API reference and CLI:
`skills/vendors/rapid7-insightvm/references/api.md`, `skills/vendors/rapid7-insightvm/scripts/rapid7_insightvm_api.py`.

## Products covered
| Product | Covered | API |
|---|---|---|
| InsightVM cloud (Insight Platform) | yes | Cloud Integrations API v4 `https://{region}.api.insight.rapid7.com/vm/v4/...` (X-Api-Key) and Bulk Export GraphQL |
| InsightVM / Nexpose Security Console (on-prem) | yes | Console API v3 `https://<console>:3780/api/3/...` (Basic auth) |
| InsightIDR, InsightConnect | no | Separate products, not mapped here |

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Rapid7 Bulk Export MCP Server | official (Rapid7 GitHub org, MIT) | https://github.com/rapid7/rapid7-bulk-export-mcp (blog: https://www.rapid7.com/blog/post/em-bulk-export-ai-ready-security-workflows-open-source-mcp-server-agent-skill) | stdio (default) or streamable HTTP (`MCP_TRANSPORT=http`, port 8000, `/mcp`, requires `MCP_AUTH_JWKS_URI`, `MCP_AUTH_ISSUER`, `MCP_AUTH_AUDIENCE`) | env `RAPID7_API_KEY`, `RAPID7_REGION` | 2026-12 |
| bibliocommons-mcp-insightvm | community (PyPI, on-prem console; has a read-only flag) | https://pypi.org/project/bibliocommons-mcp-insightvm/ | stdio (TODO-verify) | console credentials (TODO-verify) | 2026-12 |
| rapid7-mcp (SecuritahGuy) | community (InsightVM + InsightIDR + Metasploit) | https://glama.ai/mcp/servers/SecuritahGuy/rapid7-mcp | TODO-verify | TODO-verify | 2026-12 |

**Use Bulk Export MCP ≥ 0.6.2**: versions 0.2.5–0.6.1 had a GraphQL query-injection issue in the export-status
component (Rapid7 vulnerability DB).

Official tools (from the repository README): `start_rapid7_export`, `check_rapid7_export_status`,
`download_rapid7_export`, `load_rapid7_parquet`, `query_rapid7`, `get_rapid7_schema`, `get_rapid7_stats`,
`list_rapid7_exports`, `purge_rapid7_data`, `compact_rapid7_database`, `list_rapid7_orgs`, `open_rapid7_org_setup`,
`start_rapid7_multi_org_export`, `check_rapid7_multi_org_export`, `get_rapid7_org_coverage`,
`get_rapid7_dashboard_card`, `generate_rapid7_dashboard_report`; prompt `multi_org_report`.
The server exports vulnerability / policy / remediation data to **local Parquet + DuckDB** and lets the agent run
SQL (`query_rapid7`) on it: it is an analytics server, not a live console. Nothing in it changes InsightVM state.

> **Community servers:** review the code, pin a version, run them with a read-only console user, enable their
> read-only flag where available. They are not supported by Rapid7.

## Setup
```bash
pip install "git+https://github.com/rapid7/rapid7-bulk-export-mcp.git"   # pin a tag/commit in production
export RAPID7_API_KEY=...   RAPID7_REGION=us     # us, us2, us3, eu, ca, au, ap, me1, aps2
```
**Claude Code:**
```bash
claude mcp add rapid7-bulk-export --env RAPID7_API_KEY=${RAPID7_API_KEY} --env RAPID7_REGION=${RAPID7_REGION} -- rapid7-mcp-server
```
Or merge `integrations/rapid7-insightvm/mcp.json` into `.mcp.json`.

**OpenCode** (`opencode.json`):
```json
{ "mcp": { "rapid7-bulk-export": { "type": "local", "command": ["rapid7-mcp-server"],
  "environment": { "RAPID7_API_KEY": "{env:RAPID7_API_KEY}", "RAPID7_REGION": "{env:RAPID7_REGION}" }, "enabled": true } } }
```
**Codex** (`~/.codex/config.toml`):
```toml
[mcp_servers.rapid7-bulk-export]
command = "rapid7-mcp-server"
env = { RAPID7_REGION = "us" }
env_vars = ["RAPID7_API_KEY"]   # forwarded from the parent environment (TODO-verify key name in your Codex version)
```

## Least privilege
| Use | Credential | Rights |
|---|---|---|
| Tier R, cloud (v4, Bulk Export) | Insight Platform **user** API key of a read-only user, or an organization key if the org policy requires it (org keys see everything: prefer user keys scoped to sites) | Read-only InsightVM role with access to the needed sites |
| Tier R, console (v3) | dedicated console user | Custom role with "View Site Asset Data" / "View Group Asset Data" only (TODO-verify privilege names in your console) |
| Ops writes (scan start/stop, tags, exceptions) | separate console user | Site Owner / "Manage Site" on specific sites; exceptions need "Submit/Review Vulnerability Exceptions" |
| Never | — | Global Administrator for the agent |

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `vuln.findings` | R | `query_rapid7` after `start_rapid7_export`/`download_rapid7_export`/`load_rapid7_parquet`; API v4 `POST /vm/v4/integration/assets` (vulns per asset); v3 `GET /api/3/assets/{id}/vulnerabilities` | Script `rapid7_insightvm_api.py assets` / `asset-vulns` |
| `vuln.intel` | E | API v4 `POST /vm/v4/integration/vulnerabilities`; v3 `GET /api/3/vulnerabilities/{id}` (+ `/exploits`, `/malware_kits`, `/solutions`) | CVSS, risk, exploit and malware-kit flags |
| `asset.lookup` | R | API v4 `GET /vm/v4/integration/assets/{id}`; v3 `POST /api/3/assets/search`, `GET /api/3/assets/{id}` | |
| scan start/stop, tags, exceptions (not in contract) | gated | v4 `POST /vm/v4/integration/scan`, `POST /vm/v4/integration/scan/{id}/stop`; v3 `POST /api/3/sites/{id}/scans`, `POST /api/3/scans/{id}/{status}`, `PUT /api/3/tags/{id}/assets/{assetId}`, `POST /api/3/vulnerability_exceptions` | Approval + ops credential |
| asset delete | **D** | v3 `DELETE /api/3/assets/{id}` | Destroys history: deny |

## State-changing operations to gate or deny
- Bulk Export MCP: `purge_rapid7_data`, `compact_rapid7_database` change only the **local** DuckDB store (safe, but
  purge loses cached evidence: ask). `open_rapid7_org_setup` edits local org config.
- API: scan start/stop/pause/resume, tag assignment, vulnerability exception create/approve, asset delete (D), site
  changes. None are in the bundled script.

## Gotchas
- v4 regions: `us`, `us2`, `us3`, `eu`, `ca`, `au`, `ap`, `aps2`, `me1`; the key only works in its region (401 otherwise).
  Header name must be `X-Api-Key` (an `Authorization` header gives 401).
- v4 asset search uses cursor pagination (`metadata.cursor`); v3 uses `page`/`size` (max 500) with `page.totalPages`.
- Bulk Export remediation exports need `startDate`/`endDate` from 2025-08 on, different dates, ≤ 31 days apart.
- v3 console certificates are often self-signed: the script has `--insecure` for lab use only; prefer adding the CA.
- Rate limits are not published in the specs read for this pack (TODO-verify); the script backs off on 429/5xx.
