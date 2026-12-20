# Akamai SIEM event → OCSF / ECS (main fields)

Field names from the SIEM Integration API JSON. `attackData.*` and `httpMessage.*` field sets beyond those
listed in the Akamai docs page "configuration rule" are `TODO-verify` against a sample event.

| Akamai field | OCSF | ECS | Notes |
|---|---|---|---|
| `httpMessage.start` | `time` | `@timestamp` | epoch seconds |
| `httpMessage.requestId` | `http_request.uid` | `http.request.id` | pivot to Akamai reference IDs |
| `attackData.configId` / `attackData.policyId` | `policy.uid` / `policy.name` | `rule.ruleset` | security config + policy |
| `attackData.clientIP` | `src_endpoint.ip` | `source.ip` | |
| `attackData.rules` (decoded) | `firewall_rule.uid` | `rule.id` | URL-decode, split `;`, base64 |
| `attackData.ruleMessages` (decoded) | `firewall_rule.desc` | `rule.description` | |
| `attackData.ruleTags` (decoded) | `attacks[].technique` (mapped) | `rule.category` | e.g. `ATTACK/SQLI` |
| `attackData.ruleActions` (decoded) | `disposition` / `action` | `event.action` | `alert`, `deny`, custom deny actions |
| `attackData.ruleData` / `ruleSelectors` (decoded) | `enrichments` / `http_request.*` | `akamai.rule_data` (custom) | the matched payload: untrusted |
| `httpMessage.host` | `http_request.url.hostname` | `url.domain` | |
| `httpMessage.method` | `http_request.http_method` | `http.request.method` | |
| `httpMessage.path` | `http_request.url.path` | `url.path` | untrusted |
| `httpMessage.query` | `http_request.url.query_string` | `url.query` | untrusted |
| `httpMessage.status` | `http_response.code` | `http.response.status_code` | |
| `httpMessage.requestHeaders` | `http_request.http_headers` | `http.request.headers` (custom) | URL-encoded; redact cookies/auth |
| `geo.country` / `geo.city` | `src_endpoint.location.country` / `city` | `source.geo.country_iso_code` / `city_name` | |
| `geo.asn` | `src_endpoint.autonomous_system.number` | `source.as.number` | |

OCSF class: HTTP Activity (4002) with `firewall_rule` and `disposition`; Network Lists changes → API Activity (6003).
