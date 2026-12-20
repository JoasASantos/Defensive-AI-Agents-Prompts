# Imperva Cloud WAF API reference (for agents)

Sources (checked 2026-12):
- Imperva / Thales Cloud Application Security API docs: https://docs.imperva.com/bundle/cloud-application-security/page/api/api.htm
  and https://docs-cybersec.thalesgroup.com/bundle/cloud-application-security/page/apiv2/cloud-api.htm
  (JavaScript-rendered; read through the published OpenAPI files mirrored at
  `https://artifacts.apis.io/imperva/openapi/imperva-site-management-api-openapi.yml` and
  `.../imperva-traffic-statistics-and-logs-api-openapi.yml`, both declaring `https://my.imperva.com`).
- Official Thales MCP server source (confirms v3 sites/domains/policies/rules paths and headers):
  https://github.com/ThalesGroup/imperva-cloud-WAF-MCP-server (`src/cwaf_external_mcp/mcp_tools/cwaf_tools.py`).
- Official Imperva Terraform provider (confirms headers, base URLs, policies v2, v2 site rules):
  https://github.com/imperva/terraform-provider-incapsula (`incapsula/client*.go`, `provider.go`).

Anything not confirmed in those sources is marked `TODO-verify`.

## Authentication: API ID + API key headers

```bash
curl -s "https://api.imperva.com/policies/v2/policies?caid=$IMPERVA_ACCOUNT_ID&extended=true" \
  -H "x-API-Id: $IMPERVA_API_ID" -H "x-API-Key: $IMPERVA_API_KEY"
```

- Headers `x-API-Id` and `x-API-Key` on every call (both hosts). Legacy v1 calls also accepted `api_id` /
  `api_key` form parameters: do not use them (they end up in logs).
- `caid` (or `account_id` in v1) selects the account or sub-account; optional when the key has one account.

## Base URLs

| Host | APIs |
|---|---|
| `https://my.imperva.com` | `/api/prov/v1/...` (sites, ACLs, security, accounts), `/api/prov/v2/sites/{id}/rules`, `/api/prov/v3/rules`, `/api/visits/v1`, `/api/stats/v1` |
| `https://api.imperva.com` | `/sites-mgmt/v3/sites[/extended]`, `/site-domain-manager/v3/domains`, `/policies/v2/policies`, `/policies/v3/policies` |

v1 operations are `POST` with query/form parameters and return HTTP 200 with `{"res": 0, "res_message": "OK"}`
on success; **a non-zero `res` is an error** even with HTTP 200.

## Read endpoints (tier R)

| Use case | Method + path | Params | Notes |
|---|---|---|---|
| List sites (v3) | `GET https://api.imperva.com/sites-mgmt/v3/sites/extended` | `caid`, `siteIds`, `names`, `subAccIds`, `page`, `size` | Envelope `{data: [], meta: {page, size, totalElements, totalPages}}` |
| List sites (v1) | `POST https://my.imperva.com/api/prov/v1/sites/list` | `account_id`, `page_size`, `page_num` | |
| Site status and security config | `POST https://my.imperva.com/api/prov/v1/sites/status` | `site_id` | `security.waf.rules[]` (action per threat), `security.acls.rules[]` (current denylists) |
| Domains | `GET https://api.imperva.com/site-domain-manager/v3/domains` | `caid`, `siteIds`, `domainIds`, `names`, `page`, `size` | |
| Policies (v2) | `GET https://api.imperva.com/policies/v2/policies` | `caid`, `extended=true` | ACL, WHITELIST, WAF_RULES policy types |
| Policies (v3) | `GET https://api.imperva.com/policies/v3/policies` | `caid`, `extended`, `assetIds`, `policyIds`, `names`, `page`, `size` | Used by the MCP server |
| Rules (v3, account-wide) | `GET https://my.imperva.com/api/prov/v3/rules` | `caid`/`accountId`, `siteIds`, `ruleIds`, `names`, `categories`, `page_num`, `page_size` | Custom and delivery rules |
| Visits (security events) | `POST https://my.imperva.com/api/visits/v1` | `site_id` (required), `time_range` (`today`, `last_7_days`, `last_30_days`, `last_90_days`, `month_to_date`, `custom` + `start`/`end` epoch ms), `security` (e.g. `api.threats.sql_injection,api.threats.action.block_ip`), `ip`, `country`, `visit_id`, `list_live_visits`, `page_size` (max 100), `page_num` (from 0) | Response `visits[]` (SessionItem); full days only |
| Statistics | `POST https://my.imperva.com/api/stats/v1` | `site_id`/`account_id`, `time_range`, `stats` (`TODO-verify` values) | Aggregates for scoping |
| Attack Analytics incidents | `TODO-verify` (documented in the Attack Analytics API, v2 per the API index) | — | Use the hosted MCP's Attack Analytics toolset or the console meanwhile |
| Raw security logs | SIEM log integration (CEF/LEEF/W3C over SFTP/S3/API pull) | separate SIEM credentials | Query in your SIEM |

## Response endpoints (tier C: human approval required)

| Action | Capability | Method + path | Notes |
|---|---|---|---|
| Deny IPs (site ACL) | `waf.block` | `POST https://my.imperva.com/api/prov/v1/sites/configure/acl` `site_id`, `rule_id=api.acl.blacklisted_ips`, `ips=<comma list>` | Sets the list: **read current `security.acls.rules[].ips` from `sites/status` and send the merged list** (replace semantics `TODO-verify`). Rollback: send the list without the IP |
| Deny countries / URLs | `waf.block` | same, `rule_id=api.acl.blacklisted_countries` (`countries`, `continents`) or `api.acl.blacklisted_urls` (`urls`, `url_patterns`) | High blast radius |
| Custom rule (block IP, CAPTCHA, rate) | `waf.change_rule` | `POST https://my.imperva.com/api/prov/v2/sites/{siteId}/rules` body `{"name", "action": "RULE_ACTION_BLOCK_IP", "filter": "ClientIP == 203.0.113.7"}`; `DELETE .../rules/{ruleId}` | Actions from the provider: `RULE_ACTION_BLOCK`, `RULE_ACTION_BLOCK_IP`, `RULE_ACTION_BLOCK_USER`, `RULE_ACTION_CAPTCHA`, `RULE_ACTION_RATE`, `RULE_ACTION_ALERT`; filter syntax `TODO-verify` |
| WAF rule action per threat | `waf.change_rule` | `POST https://my.imperva.com/api/prov/v1/sites/configure/security` `site_id`, `rule_id` (e.g. `api.threats.sql_injection`), `security_rule_action` (e.g. `api.threats.action.block_request`) | Params confirmed in the published OpenAPI |
| Policy update | `waf.change_rule` | `PUT https://api.imperva.com/policies/v2/policies/{policyId}` | Account-wide effect; change management |

## Pagination
- v3 (`api.imperva.com`, `/api/prov/v3/rules`): `page` + `size` (or `page_num` + `page_size`); stop at
  `meta.totalPages`.
- v1 lists and visits: `page_num` (from 0) + `page_size` (visits max 100); stop when a page returns fewer items.

## Rate limits
Not stated in the pages checked (`TODO-verify`). Back off on HTTP 429; the script retries with exponential delay.

## curl examples

```bash
H=(-H "x-API-Id: $IMPERVA_API_ID" -H "x-API-Key: $IMPERVA_API_KEY")
# Sites
curl -s "${H[@]}" "https://api.imperva.com/sites-mgmt/v3/sites/extended?caid=$IMPERVA_ACCOUNT_ID&page=0&size=50"
# Security config of one site (current ACLs and WAF actions)
curl -s -X POST "${H[@]}" "https://my.imperva.com/api/prov/v1/sites/status?site_id=12345"
# Blocked SQLi visits in the last 7 days from one IP
curl -s -X POST "${H[@]}" \
  "https://my.imperva.com/api/visits/v1?site_id=12345&time_range=last_7_days&security=api.threats.sql_injection&ip=203.0.113.7&page_size=100&page_num=0"
# Tier C (ONLY after approval, response key): set the IP denylist (merged list!)
curl -s -X POST "${H[@]}" \
  "https://my.imperva.com/api/prov/v1/sites/configure/acl?site_id=12345&rule_id=api.acl.blacklisted_ips&ips=198.51.100.9,203.0.113.7"
```

## Script

`scripts/imperva_api.py` wraps sites (v3), site status (v1), domains (v3), policies (v2), rules (v3),
visits (v1, paged) and one gated response action `block-ip` (merge into the site's IP denylist) that only runs
with `--execute --confirm <ip>`. Standard library only; not tested against a live account.
