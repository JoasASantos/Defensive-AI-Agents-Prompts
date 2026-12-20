# Google Security Operations (SecOps) integration pack

Status: `mcp-official`

## Products covered
- **Google SecOps SIEM** (formerly Chronicle): UDM search, YARA-L 2.0 detection rules, curated detections,
  retrohunts, reference lists, data tables, watchlists, entity lookups, feeds and parsers.
- **Google SecOps SOAR** (formerly Siemplify): cases, alerts, entities, comments, priority.
- **Google Threat Intelligence (GTI) / VirusTotal**: file, URL, domain and IP reports, collections, threat actors,
  campaigns, IOC search, hunting rulesets.
- Security Command Center (SCC) has its own server in the same repo; it belongs to a CSPM pack and is not mapped here.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `secops` (`google-secops-mcp`, `server/secops`) | official (Google) | https://github.com/google/mcp-security/tree/main/server/secops | stdio (`uvx` / `uv run`) | Google ADC or service-account key (`SECOPS_SA_PATH`) | 2026-12 |
| `secops-soar` (`secops-soar-mcp`, `server/secops-soar`) | official (Google) | https://github.com/google/mcp-security/tree/main/server/secops-soar | stdio | `SOAR_URL` + `SOAR_APP_KEY` | 2026-12 |
| `gti` (`gti-mcp`, `server/gti`) | official (Google) | https://github.com/google/mcp-security/tree/main/server/gti | stdio | `VT_APIKEY` | 2026-12 |
| SecOps remote (hosted) MCP | official (Google-managed) | https://github.com/google/mcp-security/blob/main/docs/remote_server.md | streamable HTTP, e.g. `https://chronicle.us.rep.googleapis.com/mcp` | ADC / OAuth scope `cloud-platform`, IAM `roles/mcp.toolUser`, header `x-goog-user-project` | 2026-12 |

The repo (`google/mcp-security`, Apache-2.0, ~560 stars when checked) is Google's own. The hosted server exposes
a "strategic subset" of tools (SIEM search/rules/alerts/feeds and SOAR cases/playbooks); its full tool list was
not published in the doc, so list it with `/mcp` (Claude Code) or `tools/list`. The only hosted tool name seen in
the doc is `list_rules`. GA/preview status of the hosted server: `TODO-verify`.

## Setup

Environment variables (never commit values):

```bash
export CHRONICLE_PROJECT_ID=...        # GCP project bound to the SecOps instance
export CHRONICLE_CUSTOMER_ID=...       # SecOps instance (customer) UUID
export CHRONICLE_REGION=us             # us | eu | europe | or a regional location (europe-west2, asia-southeast1, ...)
export SECOPS_SA_PATH=/secure/path/secops-reader.json   # optional; otherwise ADC (gcloud auth application-default login)
export SOAR_URL=https://<tenant>.siemplify-soar.com     # SOAR tenant URL (TODO-verify exact host format for your tenant)
export SOAR_APP_KEY=...
export VT_APIKEY=...
```

### Claude Code
```bash
claude mcp add secops --env CHRONICLE_PROJECT_ID=$CHRONICLE_PROJECT_ID --env CHRONICLE_CUSTOMER_ID=$CHRONICLE_CUSTOMER_ID \
  --env CHRONICLE_REGION=$CHRONICLE_REGION -- uvx --from google-secops-mcp secops_mcp
claude mcp add secops-soar --env SOAR_URL=$SOAR_URL --env SOAR_APP_KEY=$SOAR_APP_KEY -- uvx secops_soar_mcp
claude mcp add gti --env VT_APIKEY=$VT_APIKEY -- uvx gti_mcp
```
Or copy `mcp.json` from this folder into the project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "secops": {
      "type": "local",
      "command": ["uvx", "--from", "google-secops-mcp", "secops_mcp"],
      "environment": {
        "CHRONICLE_PROJECT_ID": "{env:CHRONICLE_PROJECT_ID}",
        "CHRONICLE_CUSTOMER_ID": "{env:CHRONICLE_CUSTOMER_ID}",
        "CHRONICLE_REGION": "{env:CHRONICLE_REGION}"
      }
    },
    "gti": { "type": "local", "command": ["uvx", "gti_mcp"], "environment": { "VT_APIKEY": "{env:VT_APIKEY}" } }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.secops]
command = "uvx"
args = ["--from", "google-secops-mcp", "secops_mcp"]
env = { CHRONICLE_PROJECT_ID = "your-project", CHRONICLE_CUSTOMER_ID = "your-customer-uuid", CHRONICLE_REGION = "us" }

[mcp_servers.gti]
command = "uvx"
args = ["gti_mcp"]
env_vars = ["VT_APIKEY"]
```
(Codex `env` takes literal values; prefer `env_vars` to forward variables from the shell, where your Codex version supports it.)

## Least privilege

| Use | Credential | Roles / scopes |
|---|---|---|
| Read (tiers R/E) | Service account `secops-reader` | `roles/chronicle.viewer` (Chronicle API Viewer), OAuth scope `https://www.googleapis.com/auth/cloud-platform` or `.../auth/chronicle`; hosted MCP also needs `roles/mcp.toolUser` |
| Detection engineering (`siem.deploy_rule`, reference lists, data tables) | Separate SA `secops-detection-eng` | `roles/chronicle.editor` (TODO-verify a narrower custom role with `chronicle.rules.*`, `chronicle.referenceLists.*`, `chronicle.dataTables.*`) |
| SOAR read | SOAR API key bound to a read-only SOAR role | Create a dedicated SOAR API key; restrict the role's permissions in SOAR Settings (TODO-verify role names) |
| SOAR response | Separate API key | Only the playbooks/actions you allow |
| GTI | VT API key | Read-only; keep `GTI_ALLOWED_UPLOAD_DIR` **unset** unless file upload (`analyse_file`) is approved |

Never use the ingestion credentials (feeds, forwarders) for agent work.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `search_udm` (raw UDM), `search_security_events` (NL to UDM) | API: `GET /v1beta/{instance}:udmSearch` |
| `siem.get_alert` | R | `get_security_alerts`, `search_rule_alerts`, `search_curated_detections` | API: `legacy:legacySearchRulesAlerts` (v1alpha) |
| `siem.update_alert` | R* | SOAR `post_case_comment`, `change_case_priority` | Alert state lives in SOAR cases |
| `siem.list_rules` | R | `list_security_rules`, `search_security_rules`, `get_detection_rule`, `list_curated_rules` | API: `GET /v1beta/{instance}/rules` |
| `siem.deploy_rule` | C | `create_rule`, `update_rule`, `update_curated_rule_set_deployment`, `create_rule_exclusion` | Gate: detection changes |
| `case.search` / `case.get` | R | SOAR `list_cases`, `get_case_full_details`, `list_alerts_by_case`, `list_events_by_alert` | |
| `case.comment` / `case.update` | R* | SOAR `post_case_comment`, `change_case_priority` | |
| `asset.lookup` | R | `lookup_entity`, SOAR `get_entity_details`, `search_entity` | Entity context graph |
| `ti.lookup` | E | `get_ioc_matches`, `get_threat_intel` (SecOps); GTI `get_file_report`, `get_domain_report`, `get_ip_address_report`, `get_url_report`, `search_iocs` | GTI lookups send the IOC to Google/VT |
| `ti.reports` | R | GTI `search_threat_actors`, `search_campaigns`, `search_threat_reports`, `get_collection_report` | |
| `sandbox.submit` | E | GTI `analyse_file` (only if `GTI_ALLOWED_UPLOAD_DIR` set) | **Ask first**; uploads are shared with VT |
| `vuln.intel` | E | GTI `search_vulnerabilities` | |
| `fw.block_indicator` / `edr.add_ioc_block` | C | indirect: `update_reference_list`, `add_rows_to_data_table` feeding a blocking playbook | Only when a rule/playbook consumes the list |
| `idp.*`, `edr.*` containment | C | SOAR integration actions (`--integrations ...`) | Tool names depend on enabled integrations: `TODO-verify` with `/mcp` |

## Tier C/D tools exposed (gate or deny)

- **Detection changes (C):** `create_rule`, `update_rule`, `create_retrohunt` (cost/load), `update_curated_rule_set_deployment`,
  `create_rule_exclusion`, `patch_rule_exclusion`, `update_rule_exclusion_deployment`.
- **Lists and tables (C):** `create_reference_list`, `update_reference_list`, `create_data_table`, `add_rows_to_data_table`,
  `delete_data_table_rows`, `create_watchlist`, `update_watchlist`, `delete_watchlist` (D).
- **Ingestion pipeline (C/D, deny for agents):** `ingest_raw_log`, `ingest_udm_events` (can pollute evidence),
  `create_parser`, `activate_parser`, `deactivate_parser`, `create_feed`, `update_feed`, `enable_feed`, `disable_feed`,
  `delete_feed` (D), `generate_feed_secret` (D: breaks the existing feed).
- **Investigations:** `trigger_investigation` (R*, runs Gemini investigation).
- **SOAR:** `post_case_comment`, `change_case_priority` (R*); any integration action enabled with `--integrations` (C, review each).
- **GTI:** `analyse_file` (E, uploads).

Suggested Claude Code deny list: `mcp__secops__delete_feed`, `mcp__secops__generate_feed_secret`, `mcp__secops__ingest_raw_log`,
`mcp__secops__ingest_udm_events`, `mcp__secops__deactivate_parser`, `mcp__secops__disable_feed`.

## Gotchas
- **Regional endpoints:** `CHRONICLE_REGION` must match the instance location (`us`, `eu`, `europe`, or a single region such as
  `europe-west2`). Host pattern: `https://<region>-chronicle.googleapis.com`. Wrong region returns 404/permission errors.
- **API versions:** UDM search and rules are in `v1beta`/`v1`; alerts endpoints are still `v1alpha` `legacy:*` methods and may change.
- **UDM search limits:** `limit` caps results (default/max 10,000 per the UI; `TODO-verify` API max); `moreDataAvailable=true` means narrow the window.
- **`legacySearchRulesAlerts`** returns at most 10,000 alerts (`tooManyAlerts=true` when truncated).
- **Retention:** default SecOps retention is 12 months (contract-dependent, `TODO-verify` for your tenant).
- **GTI quotas:** public VT keys are rate limited (4 req/min); GTI enterprise keys have higher quotas.
- **Tenant override:** leave `CHRONICLE_ALLOW_TENANT_OVERRIDE` unset so the agent cannot switch tenants per call.
- **Community warning:** none needed (official), but pin the package version (`uvx --from google-secops-mcp==<ver>`).
