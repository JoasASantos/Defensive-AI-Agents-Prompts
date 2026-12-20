# Qualys integration pack (VMDR, CSAM)

Status: `api` (no official Qualys MCP server found; community servers listed with warnings). Checked: 2026-12.

Vendor operating skill: `skills/vendors/qualys/SKILL.md`. API reference and CLI:
`skills/vendors/qualys/references/api.md`, `skills/vendors/qualys/scripts/qualys_api.py`.

## Products covered
| Product | Covered | Notes |
|---|---|---|
| VMDR (Vulnerability Management, Detection and Response) | yes | Host list, host detections, KnowledgeBase, scans (VM/PA API, XML) |
| CSAM / Global AssetView | yes | Asset search via gateway API (JSON, JWT) |
| Policy Compliance, WAS, Patch Management, TotalCloud, EASM | no | Not mapped here (some community MCP servers cover them) |

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Official Qualys MCP server | none-known | Qualys exposes a managed MCP server only inside partner integrations (Cisco Cloud Control Studio blog, 2026-07); no customer-facing server documented | — | — | 2026-12 |
| qualys-mcp (rijul170) | community (0 stars, Glama marks it inactive) | https://github.com/rijul170/qualys-mcp | Streamable HTTP (`python -m qualys_mcp --transport streamable-http --host 127.0.0.1 --port 8781`) | env `QUALYS_USERNAME`, `QUALYS_PASSWORD`, `QUALYS_PLATFORM`, `QUALYS_API_URL`, `QUALYS_GATEWAY_URL`; client auth via `QUALYS_MCP_API_KEY` (header name TODO-verify) | 2026-12 |
| qualys-mcp (nelssec, PyPI `qualys-mcp`) | community, **archived 2026-08-12** | https://github.com/nelssec/qualys-mcp | stdio (`uvx qualys-mcp`) or HTTP | env `QUALYS_USERNAME`, `QUALYS_PASSWORD`, `QUALYS_POD` | 2026-12 |

Tools named in the rijul170 docs (partial list; run `tools/list` for the full ~360): `list_hosts`,
`list_host_detections`, `list_knowledgebase`, `launch_scan`, `search_was_findings`, `get_cs_image_vulnerabilities`.
Destructive tools are only registered with `QUALYS_ENABLE_DESTRUCTIVE=true` and need a `confirm=<id>` argument.
nelssec tools (archived): `investigate`, `assess_risk`, `check_compliance`, `plan_remediation`, `security_overview`,
`reports`, `cache_status`.

> **Community servers:** review the code, pin a commit, run with a read-only Qualys user, bind to 127.0.0.1, and
> never set `QUALYS_ENABLE_DESTRUCTIVE`. Because neither is mature, this pack's default is the bundled **API script**,
> and `mcp.json` ships empty.

## Setup
Credentials (dedicated API user):
```bash
export QUALYS_USERNAME=...  QUALYS_PASSWORD=...
export QUALYS_API_URL=https://qualysapi.qg2.apps.qualys.com      # your platform's API server URL
export QUALYS_GATEWAY_URL=https://gateway.qg2.apps.qualys.com    # your platform's gateway URL (CSAM)
```
Find both URLs for your platform in the console (**Help > About**) or https://www.qualys.com/platform-identification/.

**Claude Code / OpenCode / Codex without MCP:** let the agent run the script (`python3 skills/vendors/qualys/scripts/qualys_api.py ...`).
Allow it in Claude Code with a Bash permission rule such as `Bash(python3 skills/vendors/qualys/scripts/qualys_api.py:*)`.

If you choose the community rijul170 server (after review), start it locally, then:
```bash
claude mcp add --transport http qualys http://127.0.0.1:8781/mcp   # path TODO-verify in the server output
```
OpenCode (`opencode.json`):
```json
{ "mcp": { "qualys": { "type": "remote", "url": "http://127.0.0.1:8781/mcp", "enabled": true } } }
```
Codex (`~/.codex/config.toml`):
```toml
[mcp_servers.qualys]
url = "http://127.0.0.1:8781/mcp"   # TODO-verify path
```

## Least privilege
| Use | Credential | Qualys role / permissions |
|---|---|---|
| Tier R (hosts, detections, KB, CSAM search) | `qualys-agent-read` | **Reader** role, API access enabled, restricted to the needed asset groups / tags; CSAM: view-only permission |
| Scans, tags, ignore/exception (operational writes) | separate `qualys-agent-ops` | Scanner or Unit Manager on the specific asset groups only |
| Never | — | Manager (subscription admin) for an agent |

Enable "API access" on the user and, if possible, restrict API source IPs in the subscription settings.

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `vuln.findings` | R | API `/api/<ver>/fo/asset/host/vm/detection/?action=list`; community `list_host_detections` | Script `qualys_api.py detections` |
| `vuln.intel` | E | API `/api/<ver>/fo/knowledge_base/vuln/?action=list` (QID → CVE, CVSS, threat intel); community `list_knowledgebase` | Script `qualys_api.py kb` |
| `asset.lookup` | R | API `/api/<ver>/fo/asset/host/?action=list`; CSAM `POST /rest/2.0/search/am/asset`; community `list_hosts` | Script `qualys_api.py hosts`, `csam` |
| `cloud.inventory` | R | CSAM asset search (cloud assets) | Partial |
| scan launch, tagging, ignore vuln (not in contract) | gated | API / community `launch_scan` | Approval + ops credential |

## Write / state-changing operations to gate or deny
- Community rijul170: `launch_scan` and every write tool; destructive set behind `QUALYS_ENABLE_DESTRUCTIVE`.
- nelssec: `reports` (generate/delete), `cache_status` (clear).
- API: scan launch, asset tag changes, ignoring/restoring detections, asset purge (**D**: purge deletes host data).

## Gotchas
- **Rate and concurrency limits** per subscription/user: headers `X-RateLimit-Limit`, `X-RateLimit-Window-Sec`,
  `X-RateLimit-Remaining`, `X-RateLimit-ToWait-Sec`, `X-Concurrency-Limit-Limit`, `X-Concurrency-Limit-Running`.
  Exceeding returns **HTTP 409** (not 429). Run one call at a time.
- **X-Requested-With** header is mandatory on VM/PA API calls.
- **API versions:** host detection exists as v2.0 to v6.0; v4.0 reached EOL in 2026-06; some v2.0/v3.0 APIs show
  end-of-support warnings. Check your subscription's API version notices and set `--api-version` (TODO-verify per pod).
- **XML** by default for VM/PA APIs; pagination by `<WARNING><CODE>1980</CODE><URL>` (next batch with `id_min`).
- **CSAM JWT** expires after 4 hours; gateway host differs per platform (`gateway.qg1.apps.qualys.com`, `qg2`, EU...).
- Platform/pod mismatch gives 401: always use your own pod URLs.
