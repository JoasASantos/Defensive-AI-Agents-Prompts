# WAF virtual patch: staging review and verification queries

> **Validate field names** against your schema before running: WAF log schemas vary by vendor and connector
> (Azure WAF diagnostics, AWS WAF logs, Cloudflare Logpush, Akamai SIEM integration). Replace `<RULE_ID>`,
> `<HOST>`, `<PATH>`, `<T0>` (block time UTC).

## 1. Staged rule hits, split for FP review

**KQL (Azure WAF, AzureDiagnostics / resource-specific tables)**
```kql
AzureDiagnostics
| where Category in ("FrontDoorWebApplicationFirewallLog", "ApplicationGatewayFirewallLog")
| where TimeGenerated > ago(24h)
| where ruleName_s == "<RULE_ID>" or ruleId_s == "<RULE_ID>"
| summarize Hits=count(), Clients=dcount(clientIP_s), SampleUris=make_set(requestUri_s, 10)
  by action_s, clientIP_s, host_s
| order by Hits desc
```

**SPL (AWS WAF logs)**
```spl
index=waf sourcetype=aws:waf earliest=-24h
  (terminatingRuleId="<RULE_ID>" OR nonTerminatingMatchingRules{}.ruleId="<RULE_ID>")
| stats count dc(httpRequest.clientIp) as clients values(httpRequest.uri) as uris by action httpRequest.clientIp httpRequest.country
| sort - count
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours
| WHERE rule.id == "<RULE_ID>" OR rule.name == "<RULE_ID>"
| STATS hits = COUNT(*), clients = COUNT_DISTINCT(source.ip) BY event.action, source.ip, url.path, user_agent.original
| SORT hits DESC
```
Classify each source: exploit (payload matches CVE pattern), scanner (known scanner UA/ASN, many paths),
legitimate (known customer/partner, normal flow before/after). Any legitimate hit blocks promotion.

## 2. Legitimate-traffic health on the protected path (before vs. after T0)

**KQL**
```kql
AzureDiagnostics
| where Category in ("FrontDoorAccessLog","ApplicationGatewayAccessLog")
| where TimeGenerated between (datetime(<T0>) - 24h .. datetime(<T0>) + 2h)
| where requestUri_s has "<PATH>"
| summarize Total=count(), Forbidden=countif(toint(httpStatusCode_s) == 403)
  by Period=iff(TimeGenerated < datetime(<T0>), "before", "after"), bin(TimeGenerated, 1h)
```

**SPL**
```spl
index=web host="<HOST>" uri_path="<PATH>*" earliest=-24h
| eval period=if(_time < strptime("<T0>","%Y-%m-%dT%H:%M:%SZ"),"before","after")
| stats count as total count(eval(status=403)) as forbidden by period
| eval rate_403=round(forbidden/total*100,2)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>") - 24 hours
| WHERE url.domain == "<HOST>" AND STARTS_WITH(url.path, "<PATH>")
| EVAL period = CASE(@timestamp < TO_DATETIME("<T0>"), "before", "after")
| STATS total = COUNT(*), forbidden = SUM(CASE(http.response.status_code == 403, 1, 0)) BY period
| EVAL rate_403 = ROUND(forbidden * 100.0 / total, 2)
```
Pass: 403 rate after ≤ 2× before, and no 403s for known customer/partner sources.

## 3. Bypass check
Search access logs after `<T0>` for requests to `<PATH>` with the exploit signature (and encoded variants)
that returned 2xx: any row means the rule does not match all variants or the origin is reachable directly.
