# Cloudflare → OCSF / ECS (main fields)

GraphQL `firewallEventsAdaptive` names first; Logpush HTTP-requests names in brackets (`TODO-verify` against your dataset version).

| Cloudflare field | OCSF | ECS | Notes |
|---|---|---|---|
| `datetime` [`EdgeStartTimestamp`] | `time` | `@timestamp` | UTC |
| `rayName` [`RayID`] | `metadata.uid` / `http_request.uid` | `http.request.id` | Key to pivot across datasets |
| `action` [`SecurityAction`] | `disposition` / `action` | `event.action` | `block`, `managed_challenge`, `log`, `skip`... |
| `source` [`SecuritySources`] | `firewall_rule.type` | `rule.ruleset` | `firewallManaged`, `firewallCustom`, `rateLimit`, `bot`... |
| `ruleId` [`SecurityRuleID`] | `firewall_rule.uid` | `rule.id` | |
| `description` [`SecurityRuleDescription`] | `firewall_rule.desc` | `rule.description` | |
| `clientIP` [`ClientIP`] | `src_endpoint.ip` | `source.ip` | |
| `clientAsn` [`ClientASN`] | `src_endpoint.autonomous_system.number` | `source.as.number` | |
| `clientCountryName` [`ClientCountry`] | `src_endpoint.location.country` | `source.geo.country_iso_code` | |
| `clientRequestHTTPHost` [`ClientRequestHost`] | `http_request.url.hostname` | `url.domain` | |
| `clientRequestPath` [`ClientRequestPath`] | `http_request.url.path` | `url.path` | untrusted |
| `clientRequestQuery` [`ClientRequestURI`] | `http_request.url.query_string` | `url.query` | untrusted |
| `clientRequestHTTPMethodName` [`ClientRequestMethod`] | `http_request.http_method` | `http.request.method` | |
| `userAgent` [`ClientRequestUserAgent`] | `http_request.user_agent` | `user_agent.original` | untrusted |
| `edgeResponseStatus` [`EdgeResponseStatus`] | `http_response.code` | `http.response.status_code` | |
| [`BotScore`] | `risk_score` (enrichment) | `cloudflare.bot.score` (custom) | 1 = automated, 99 = human |
| Access log `user_email` | `actor.user.email_addr` | `user.email` | |
| Access log `ip_address` | `src_endpoint.ip` | `source.ip` | |
| Access log `allowed` | `status` (Success/Failure) | `event.outcome` | |
| Audit `actor.email` / `action.type` / `resource.type` | `actor.user.email_addr` / `activity_name` / `resources[].type` | `user.email` / `event.action` / `cloud.service.name` | |

OCSF classes: WAF events → HTTP Activity (4002) with `firewall_rule`; Access logins → Authentication (3002);
audit logs → API Activity (6003); Gateway DNS → DNS Activity (4003).
