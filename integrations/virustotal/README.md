# VirusTotal / Google Threat Intelligence integration pack

Status: `mcp-official`

## Products covered
- **VirusTotal API v3** (public, premium/private and VT Intelligence): file, URL, domain and IP reports, relationships,
  sandbox behaviour summaries, VT Intelligence search, Livehunt / IoC Stream notifications, collections.
- **Google Threat Intelligence (GTI)**: the same API v3 with Mandiant-curated collections (threat actors, campaigns,
  malware families, reports, vulnerabilities) and threat profiles, via the GTI MCP server.
- **VTAI** (`ai.virustotal.com`): VirusTotal's agent-first front door (OAuth or Agent Token, free within quotas,
  separate from VirusTotal account privileges).

**Overlap with `google-secops`:** the GTI MCP server (`google/mcp-security`, `server/gti`) is also documented in
`integrations/google-secops`. If you run Google SecOps, configure GTI **once** (same server name `gti`) and use this
pack's skill for enrichment depth; use `google-secops` for SIEM/SOAR work. Do not register two GTI servers.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| VirusTotal MCP / VTAI (`vt-mcp`, PyPI 0.9.9) | official (VirusTotal) | https://github.com/VirusTotal/virustotal-mcp, docs https://virustotal.readme.io/docs/vtai-overview, install https://ai.virustotal.com/install.md | remote HTTP `https://ai.virustotal.com/mcp`; local stdio (`vt-mcp`) | Remote: browser OAuth (Google sign-in; scopes `vt:reports:read`, `vt:submissions:write`, `vt:network-analysis:write`) or Agent Token. Local: `VTAI_TOKEN_FILE` (or `VTAI_TOKEN`) | 2026-12 |
| Google Threat Intelligence MCP (`gti-mcp`, PyPI 0.1.4) | official (Google SecOps team) | https://github.com/google/mcp-security/tree/main/server/gti, docs https://google.github.io/mcp-security/servers/gti_mcp.html | stdio | `VT_APIKEY` (VirusTotal / GTI API key); optional `GTI_ALLOWED_UPLOAD_DIR` enables uploads | 2026-12 |
| `@burtthecoder/mcp-virustotal` | community (BurtTheCoder, ~158 stars, MIT) | https://github.com/BurtTheCoder/mcp-virustotal | stdio (default) or `httpStream` (**no auth** on HTTP) | `VIRUSTOTAL_API_KEY` | 2026-12 |

Community server warning: review the code, pin a version or commit, run it with a least-privilege key, and never expose
its unauthenticated HTTP mode beyond localhost.

### Which one?
- **Enterprise SOC with a VT/GTI license** → `gti` server (full API key privileges: relationships, behaviour, collections,
  threat actors, Intelligence search, hunting rulesets). Your licence quota applies.
- **No VT license / quick start** → VTAI remote (reports only, 60 queries/min and 1,000/day per the VTAI install page).
  VTAI accounts do **not** inherit VirusTotal account privileges.
- Script (`skills/vendors/virustotal/scripts/virustotal_api.py`) → API key, read-only, batch work.

### Tools (copied from the server docs, 2026-12)
- **VTAI** (docs list 7 common tools + 1 stdio-only): `get_file_report`, `get_url_report`, `get_domain_report`,
  `get_ip_report`, `submit_file`, `get_submission`, `get_analysis`; stdio only `submit_local_file`.
  The GitHub README (v0.9.9) also lists `submit_url`, `reanalyze_domain`, `reanalyze_ip` and hosted-only
  `submit_attachment`. Run `/mcp` or `tools/list` to see your build.
- **GTI** (28): collections `get_collection_report`, `get_entities_related_to_a_collection`, `search_threats`,
  `search_campaigns`, `search_threat_actors`, `search_malware_families`, `search_software_toolkits`,
  `search_threat_reports`, `search_vulnerabilities`, `get_collection_timeline_events`; files `get_file_report`,
  `get_entities_related_to_a_file`, `get_file_behavior_report`, `get_file_behavior_summary`, `analyse_file`;
  `search_iocs`; network `get_domain_report`, `get_entities_related_to_a_domain`, `get_ip_address_report`,
  `get_entities_related_to_an_ip_address`; URLs `get_url_report`, `get_entities_related_to_an_url`; hunting
  `get_hunting_ruleset`, `get_entities_related_to_a_hunting_ruleset`; threat profiles `list_threat_profiles`,
  `get_threat_profile`, `get_threat_profile_recommendations`, `get_threat_profile_associations_timeline`.
- **Community (BurtTheCoder)**: `get_file_report`, `get_url_report`, `get_ip_report`, `get_domain_report`,
  `get_file_relationship`, `get_url_relationship`, `get_ip_relationship`, `get_domain_relationship`, `search_vt`,
  `get_file_behaviour_summary`, `get_collection`. Note: its `get_url_report` may **submit** the URL for scanning
  (TODO-verify in source before use with sensitive URLs).

## Setup

### Claude Code
```bash
# GTI (API key; same entry as integrations/google-secops; skip if already configured there)
claude mcp add gti --env VT_APIKEY=${VT_APIKEY} -- uvx gti_mcp
# VTAI remote (browser OAuth; approve only vt:reports:read for the agent)
claude mcp add --transport http virustotal https://ai.virustotal.com/mcp
# then /mcp → authenticate
```
VirusTotal also ships a Claude Code plugin (`claude plugin marketplace add VirusTotal/virustotal-mcp`,
`claude plugin install virustotal@virustotal`); keep only one VirusTotal entry. Or merge `mcp.json` from this folder.
(`uvx gti_mcp` follows the `google-secops` pack; the upstream docs run `uv --directory <repo>/server/gti/gti_mcp run server.py`
from a clone: TODO-verify the console-script name of the `gti-mcp` package if `uvx` fails.)

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "gti": { "type": "local", "command": ["uvx", "gti_mcp"], "environment": { "VT_APIKEY": "{env:VT_APIKEY}" }, "enabled": true },
    "virustotal": { "type": "remote", "url": "https://ai.virustotal.com/mcp", "enabled": true }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.gti]
command = "uvx"
args = ["gti_mcp"]
env_vars = ["VT_APIKEY"]

[mcp_servers.virustotal]
url = "https://ai.virustotal.com/mcp"
# then: codex mcp login virustotal   (documented by VirusTotal)
```

## Least privilege
- **VT API keys are per user and carry all of that user's privileges** (no scopes). Create a dedicated service
  account / user in your VT group for the agent (VT Enterprise supports service accounts with their own quotas), not an
  analyst's personal key. Keep its group quota allocation small.
- **Read/enrich (R/E):** the agent key for lookups, relationships, behaviour, search. Leave `GTI_ALLOWED_UPLOAD_DIR`
  **unset** so `analyse_file` is disabled.
- **Uploads / scans (`sandbox.submit`, tier E but sensitive):** uploads and URL scans are **shared with the VT
  community**. Enable only with a separate key or a dedicated upload directory, and ask every time.
- **VTAI OAuth:** grant only `vt:reports:read` to the agent connection; `vt:submissions:write` and
  `vt:network-analysis:write` allow uploads, URL submissions and reanalysis without per-call confirmation.
- Livehunt ruleset edits, comments, votes, private scanning, deleting IoC Stream notifications: not for the agent.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `ti.lookup` | E | GTI `get_file_report`, `get_domain_report`, `get_ip_address_report`, `get_url_report`, `get_entities_related_to_*`; VTAI `get_*_report`; API `GET /files/{id}`, `/domains/{domain}`, `/ip_addresses/{ip}`, `/urls/{id}`, `/{type}/{id}/{relationship}` | Hash lookups do not upload files. Some docs warn queried IoCs may be added to the VT dataset: ask before looking up internal or non-public values |
| `ti.reports` | R | GTI `search_threat_actors`, `search_campaigns`, `search_malware_families`, `search_threat_reports`, `get_collection_report`, `get_threat_profile`; API `GET /collections/{id}` | GTI licence for curated collections |
| `sandbox.submit` | E (ask) | GTI `analyse_file` (needs `GTI_ALLOWED_UPLOAD_DIR`); VTAI `submit_file`, `submit_local_file`, `submit_url`; API `POST /files`, `POST /urls` | Shared with the community. **Ask first**; never internal documents |
| (sandbox results) | R | GTI `get_file_behavior_summary`, `get_file_behavior_report`; API `GET /files/{id}/behaviour_summary` | Premium for behaviour data |
| `edr.file_prevalence` (global) | E | `get_file_report` (`times_submitted`, `first_submission_date`, `unique_sources`) | Internet-wide prevalence, not your fleet |
| `vuln.intel` | E | GTI `search_vulnerabilities`; API Intelligence search on vulnerability collections (TODO-verify) | |
| hunting (Livehunt / IoC Stream) | R | GTI `get_hunting_ruleset`, `get_entities_related_to_a_hunting_ruleset`; API `GET /ioc_stream` | VT Intelligence/Hunting licence |
| `fw.block_indicator`, `edr.add_ioc_block` | C | manual / control packs | VT has no blocking |

Not provided: SIEM, EDR, identity, case management.

## Tier C/D and sharing-sensitive tools (gate or deny)
| Tool / endpoint | Effect | Suggested policy |
|---|---|---|
| GTI `analyse_file`; VTAI `submit_file`, `submit_local_file`, `submit_attachment`; API `POST /files` | Uploads a file, **visible to VT customers**, cannot be recalled reliably | ask every time; deny when the file may be internal |
| VTAI `submit_url`, `reanalyze_domain`, `reanalyze_ip`; API `POST /urls`, `POST /{files,urls,domains,ip_addresses}/{id}/analyse` | Visible scan; URL may contain tokens; tips off an attacker watching their infra | ask |
| Comments / votes / Livehunt ruleset create-update-delete / IoC Stream delete (API) | Public or org-wide state change | not exposed by the servers above; deny in the script |

Claude Code example (`.claude/settings.json`):
```json
{ "permissions": { "ask": [
  "mcp__gti__analyse_file", "mcp__virustotal__submit_file", "mcp__virustotal__submit_local_file",
  "mcp__virustotal__submit_url", "mcp__virustotal__reanalyze_domain", "mcp__virustotal__reanalyze_ip"
] } }
```

## Gotchas
- **Public API:** 4 requests/min, plus daily and monthly quotas; non-commercial use only. Premium/GTI quotas are per
  contract. Quota exhaustion returns HTTP 429 `QuotaExceededError` (daily quotas reset 00:00 UTC).
- **VTAI:** 60 admitted queries per 60 s and 1,000 per UTC day, shared between REST and MCP for the same token.
- URL IDs are the **unpadded base64url** of the URL (or the SHA-256 of the canonical URL), not the raw URL.
- `last_analysis_stats.malicious = 0` is not "clean": new or targeted samples are often unknown. A hash not found
  (404 `NotFoundError`) is evidence of rarity, not innocence.
- Detection names vary per engine; use `popular_threat_classification` and GTI verdicts for family names.
- Uploading to "check" a file leaks it. Look up the hash first; an unknown hash is **not** a reason to upload.
- Intelligence search (`/intelligence/search`) needs premium privileges; fuzzy-hash searches are throttled (~15/min).
- Single global endpoint `https://www.virustotal.com/api/v3`; no regional clouds.
