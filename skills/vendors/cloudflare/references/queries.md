# Cloudflare query pack

Three query surfaces:
1. **GraphQL Analytics** (`firewallEventsAdaptive`, `httpRequestsAdaptiveGroups`): recent edge data (≈ 31 days max, plan-dependent).
2. **Rules language** (wirefilter expressions) used in WAF custom rules, rate limiting and Gateway policies:
   `http.request.uri.path`, `ip.src`, `ip.src.asnum`, `ip.src.country`, `http.user_agent`, `cf.bot_management.score`,
   `cf.waf.score`, `cf.threat_score` (legacy), operators `eq`, `ne`, `contains`, `matches` (regex, plan-dependent), `in {}` / `in $list`.
3. **Logpush data in your SIEM** (fields `ClientIP`, `ClientRequestHost`, `ClientRequestPath`, `EdgeResponseStatus`,
   `SecurityAction`/`WAFAction` (`TODO-verify` per dataset version), `RayID`, `BotScore`). Examples below in KQL and SPL.

Always check field names against your dataset (`TODO-verify` with GraphQL introspection or a sample Logpush row).

## GraphQL (run with `cloudflare_api.py` or `execute` → `/graphql`)

**1. Top blocked client IPs in the last hour**
```graphql
query($zoneTag: string, $start: Time, $end: Time) { viewer { zones(filter:{zoneTag:$zoneTag}) {
  firewallEventsAdaptiveGroups(limit: 20, filter:{datetime_geq:$start, datetime_leq:$end, action:"block"},
    orderBy:[count_DESC]) { count dimensions { clientIP clientAsn clientCountryName } } } } }
```

**2. Everything one IP did at the edge (security events)**
```graphql
firewallEventsAdaptive(filter:{datetime_geq:$start, datetime_leq:$end, clientIP:"203.0.113.7"},
  limit:500, orderBy:[datetime_ASC]) { datetime action source ruleId clientRequestPath clientRequestQuery userAgent }
```

**3. Which rules/sources fire most (tuning view)**
```graphql
firewallEventsAdaptiveGroups(limit:25, filter:{datetime_geq:$start, datetime_leq:$end}, orderBy:[count_DESC])
  { count dimensions { source ruleId action } }
```

**4. Attack paths: top targeted paths with block or challenge**
```graphql
firewallEventsAdaptiveGroups(limit:20, filter:{datetime_geq:$start, datetime_leq:$end, action_in:["block","managed_challenge"]},
  orderBy:[count_DESC]) { count dimensions { clientRequestHTTPHost clientRequestPath } }
```

**5. Origin error spike (possible DDoS or exploitation) from HTTP requests dataset**
```graphql
httpRequestsAdaptiveGroups(limit:50, filter:{datetime_geq:$start, datetime_leq:$end, edgeResponseStatus_geq:500},
  orderBy:[datetimeMinute_ASC]) { count dimensions { datetimeMinute edgeResponseStatus } }
```
(`httpRequestsAdaptiveGroups` dimension names: `TODO-verify` by introspection.)

## Rules-language snippets (WAF custom rules, after approval)

**6. Block a confirmed scanner list**: `(ip.src in $ir_blocklist)` → action Block.
**7. Challenge suspicious automation on login**: `(http.request.uri.path eq "/login" and cf.bot_management.score lt 30)` → Managed Challenge.
**8. Exploit path pattern (e.g. path traversal)**: `(http.request.uri.path contains "../" or url_decode(http.request.uri.query) contains "../")` → Log first, then Block.

## Logpush data in the SIEM

**9. KQL: credential stuffing on login endpoints (many IPs, many failures)**
```kql
CloudflareHttpRequests  // table name depends on your connector: TODO-verify
| where TimeGenerated > ago(1h) and ClientRequestPath has "/login" and ClientRequestMethod == "POST"
| summarize req=count(), ips=dcount(ClientIP), fails=countif(EdgeResponseStatus in (401,403)) by bin(TimeGenerated,5m)
| where req > 500 and fails * 1.0 / req > 0.5
```

**10. SPL: single IP hitting many hosts and paths (scanner)**
```spl
index=cloudflare sourcetype=cloudflare:json earliest=-24h
| stats dc(ClientRequestHost) as hosts dc(ClientRequestPath) as paths count by ClientIP ClientASN
| where paths > 200 | sort - paths
```

**11. KQL: Gateway DNS queries to newly seen domains by one user**
```kql
CloudflareGatewayDns  // TODO-verify table/fields (QueryName, Email, ResolverDecision)
| where TimeGenerated > ago(24h) and Email =~ "jdoe@example.com"
| summarize first=min(TimeGenerated), n=count() by QueryName, ResolverDecision | order by first desc
```

**12. SPL: Access logins from new countries**
```spl
index=cloudflare sourcetype=cloudflare:access earliest=-30d
| stats earliest(_time) as first values(Country) as countries by Email
| where first > relative_time(now(), "-1d")
```

**13. Audit: who changed WAF or DNS in the last 72 h** (API, no SIEM needed)
`cloudflare_api.py audit-logs --since 72h` then filter `resource.type` for `firewall`, `dns`, `ruleset`, `access`.
