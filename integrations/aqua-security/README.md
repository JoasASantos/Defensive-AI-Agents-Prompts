# Aqua Security integration pack

Status label: **`mcp-official`** for open-source Trivy scanning (Trivy MCP) and for Aqua Compass (announced, tool
names not public); **`api`** for Aqua Platform reads (Workload Protection API).

## Products covered
- **Aqua Platform (CNAPP)**: Workload Protection (formerly CSP/Enterprise): image and host vulnerability risks,
  image assurance (allow/disallow), enforcers and enforcer groups, runtime policies (container/host drift,
  blocking), vShield virtual patches, audit events; CSPM (CloudSploit-based); supply-chain security.
- **Aqua Compass** (runtime investigation/containment MCP server announced 2026-04-22).
- **Trivy** (open source, Apache-2.0, by Aqua): vulnerability, misconfiguration, secret and license scanner for
  images, filesystems, repos, Kubernetes and IaC. Useful without any Aqua license, and the scanner behind many
  CI pipelines. Covered here as an open-source note with its official MCP plugin.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Aqua Compass | official | Announcement: https://www.aquasec.com/news/aqua-security-turns_runtime_intelligence_into_action_with_agentic_response_risk_daskboards/ (docs behind customer login at docs.aquasec.com) | TODO-verify | TODO-verify | 2026-12 |
| `aquasecurity/trivy-mcp` (Trivy plugin, "experimental") | official (Aqua OSS) | https://github.com/aquasecurity/trivy-mcp | stdio (default), streamable-http, sse (`trivy mcp -t <transport> -p 23456`) | none for local scans; optional Aqua Platform login (`trivy mcp auth login --key --secret --region`, stored in OS keychain) | 2026-12 |
| `hackerdogs/trivy-security-mcp` (Docker Hub), `norbinsh/cursor-mcp-trivy` | community | https://hub.docker.com/r/hackerdogs/trivy-security-mcp, https://github.com/norbinsh/cursor-mcp-trivy | stdio | none | 2026-12 (not recommended: use the official plugin) |

**Aqua Compass:** publicly described only as an MCP server "embedded directly within Aqua's runtime security
workflows" for "agentic investigation, containment and remediation of runtime incidents", for example isolating a
compromised pod and generating a hardened runtime policy for a namespace, with a human in the loop. No public tool
list, endpoint or auth details. Customers: get the docs from Aqua, list the tools with `/mcp` (Claude Code) or a
`tools/list` call, then fill the `TODO-verify` entries in `capabilities.yaml`. Expect containment tools: gate them.

**Trivy MCP tools** (from `pkg/tools/*` in the repo source): `scan_filesystem`, `scan_image`, `scan_repository`,
`findings_list`, `findings_get`, `trivy_version`. All are read-only scans; with `--use-aqua-platform` scans are
evaluated against Aqua assurance policies. They scan **local** paths, images and remote git repositories: the agent
should only scan targets the analyst names.

## Setup

### Trivy MCP
```bash
trivy plugin install mcp           # requires Trivy installed
trivy mcp                          # stdio
```
Claude Code:
```bash
claude mcp add trivy -- trivy mcp
```
OpenCode (`opencode.json`):
```json
{"mcp": {"trivy": {"type": "local", "command": ["trivy", "mcp"], "enabled": true}}}
```
Codex (`~/.codex/config.toml`):
```toml
[mcp_servers.trivy]
command = "trivy"
args = ["mcp"]
```
Optional Aqua Platform mode: `trivy mcp auth login --key "$AQUA_KEY" --secret "$AQUA_SECRET" --region "<region>"`
once, then use `args = ["mcp", "--use-aqua-platform"]`. Supported region values: TODO-verify (docs show `us-east-1` as example).

### Aqua Compass
TODO-verify with Aqua customer documentation (URL, transport, auth). Add it beside Trivy once confirmed; do not
guess an endpoint.

### Aqua Platform API (no MCP for reads)
Use `skills/vendors/aqua-security/scripts/aqua_security_api.py` with env vars `AQUA_API_KEY`, `AQUA_API_SECRET`,
`AQUA_URL` (e.g. `https://cloud.aquasec.com`). See `skills/vendors/aqua-security/references/api.md`.

## Least privilege
- Create **API keys** in Aqua (Account Management > Settings > API Keys). The token request body supports
  `allowed_endpoints`, `csp_roles` and `validity`, so restrict the token to the endpoints the agent needs.
- **Read key** (`aqua-agent-read`): a Workload Protection role with read/view permissions on Images, Risks
  (vulnerabilities), Enforcers, Runtime Policies, Audit; no write. Exact permission-set names: TODO-verify in
  Settings > Permission Sets.
- **Response key** (`aqua-agent-response`): adds write on Images (allow/disallow), Runtime Policies and Enforcer
  groups. Keep it in a separate config, used only after approval.
- Username/password sign-in (`/v2/signin`) does not work for SSO-enforced users and puts a password in env:
  prefer API keys.
- Application scopes in Aqua limit which images/hosts/clusters a role can see: assign the agent role a scope.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `vuln.findings` | R | API `GET /api/v2/risks/vulnerabilities`, `GET /api/v2/images/{registry}/{repo}/{tag}`; Trivy MCP `scan_image`, `findings_list` | |
| `cspm.findings` | R | manual / API TODO-verify (CSPM API on `api.cloudsploit.com`) | Aqua CSPM endpoints not confirmed publicly |
| `k8s.inventory` | R | API `GET /api/v1/hostsbatch` (enforcer groups); manual for workloads | Hosts/workloads list endpoint TODO-verify |
| `edr.host_info` | R | manual (Infrastructure > Hosts / Enforcers) | API TODO-verify |
| `edr.get_alert`, `edr.search_telemetry` | R | manual (Incidents / Audit) or SIEM export; Aqua Compass TODO-verify | Audit/incident API path TODO-verify; most teams forward Aqua audit to the SIEM (syslog/webhook) |
| `edr.process_tree` | R | Aqua Compass TODO-verify; manual (incident view) | |
| `siem.search` | R | via your SIEM where Aqua audit events land | |
| `waf.rules` / `fw.get_rules` | R | API `GET /api/v2/runtime_policies/{name}` | Runtime policies include drift, network and blocking controls |
| `cloud.quarantine_resource` | C | API `POST /api/v1/images/disallow` (block an image from running) ; rollback `POST /api/v1/images/allow` | Enforcer in enforce mode required |
| `edr.isolate_host` | C | Aqua Compass TODO-verify; manual: runtime policy / network firewall policy in enforce mode | |
| `fw.change_rule` / `waf.change_rule` | C | API `PUT /api/v2/runtime_policies/{name}` | Change runtime policy (e.g. switch to enforce, add blocked executables) |
| `edr.remediate_host` | D | manual (redeploy fixed image), API `DELETE /api/v2/images/{registry}/{repo}/{tag}` removes the image from Aqua inventory only | Deletion is D and rarely needed |
| `case.update` | R* | API `POST /api/v2/risks/acknowledge` (acknowledge a vulnerability with comment/expiry) | Risk acceptance: requires approval per vuln policy |

## Tier C/D actions to gate or deny
- Trivy MCP: none (read-only scans). Still restrict scan targets.
- Aqua Compass: assume containment/remediation tools exist (pod isolation, runtime policy generation): gate all
  of them in the client (`ask`), TODO-verify names.
- API: `images/disallow`, `images/allow`, `runtime_policies` POST/PUT/DELETE, `hostsbatch` POST/PUT/DELETE,
  `images` DELETE, `risks/acknowledge` POST and `risks/acknowledge/multiple` DELETE, `images/rescan` (R*, load only).

## Gotchas
- **Two hosts:** tokens come from the regional CSPM/auth host (`https://api.cloudsploit.com`,
  `eu-1.`, `asia-1.`, `asia-2.`, `ap-2.api.cloudsploit.com`); Workload Protection calls go to your tenant's
  `ese_url` (`https://<env-id>.cloud.aquasec.com`), discovered with `GET https://prov[-<region>].cloud.aquasec.com/v1/envs`.
- **HMAC signing:** API-key token requests are signed: hex HMAC-SHA256 of `timestamp + METHOD + path + body` with
  the secret, sent as `X-API-Key`, `X-Timestamp`, `X-Signature`. Clock skew breaks it.
- **Self-hosted (on-prem) Aqua** uses `POST <console>/api/v1/login` instead; the script supports SaaS only.
- **Pagination:** `page` + `pagesize` with `count` in responses.
- **Rate limits:** not published in public pages: TODO-verify; the script backs off on 429.
- **Docs are gated** (docs.aquasec.com needs a customer login). Endpoints here come from Aqua's own open-source
  Terraform provider (`aquasecurity/terraform-provider-aquasec`) and a public Aqua support article.
