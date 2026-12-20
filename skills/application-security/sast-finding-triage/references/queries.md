# SAST triage: exploitation-signal queries for a flagged route

Use only for high/critical findings on deployed, internet-facing code (workflow step 7). Table and field
names are **examples** (Sentinel WAF/AppGW tables, Splunk CIM Web, Elastic ECS). **Validate every field name
and index against your local schema before running.** Replace `<…>`. Default lookback: 30 days.

## 1. WAF hits on the affected route, by rule and client

**KQL (Azure WAF / Front Door)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(30d) and Category in ("ApplicationGatewayFirewallLog","FrontDoorWebApplicationFirewallLog")
| where requestUri_s has "<route>"
| summarize hits=count(), rules=make_set(ruleId_s), actions=make_set(action_s) by clientIp_s
| order by hits desc
```

**SPL**
```spl
index=waf earliest=-30d uri_path="*<route>*"
| stats count values(signature) as rules values(action) as actions by src_ip | sort - count
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND url.path LIKE "*<route>*" AND rule.name IS NOT NULL
| STATS hits = COUNT(*), rules = VALUES(rule.name), actions = VALUES(event.action) BY source.ip
| SORT hits DESC
```

## 2. Payload-class patterns reaching the app (allowed, 2xx/5xx)

Adapt the regex to the CWE: SQLi `(?i)(union(\s|%20|\+)+select|sleep\(|benchmark\(|' or '|--\s)`,
command injection `(;|\||%7C|\$\(|`)(id|whoami|curl|wget|nslookup)`, path traversal `(\.\./|%2e%2e%2f|%252e)`,
SSRF `(169\.254\.169\.254|metadata\.google|localhost|127\.0\.0\.1|\[::1\])`.

**KQL (Web logs, W3CIISLog example)**
```kql
W3CIISLog
| where TimeGenerated > ago(30d) and csUriStem has "<route>"
| where csUriQuery matches regex @"<regex>"
| summarize n=count(), statuses=make_set(scStatus), sizes=make_set(scBytes) by cIP, csUserAgent
```

**SPL**
```spl
index=web earliest=-30d uri_path="*<route>*"
| regex uri_query="<regex>"
| stats count values(status) as statuses avg(bytes_out) as avg_bytes by src_ip http_user_agent
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND url.path LIKE "*<route>*" AND url.query RLIKE "<regex>"
| STATS n = COUNT(*), statuses = VALUES(http.response.status_code), avg_bytes = AVG(http.response.body.bytes)
    BY source.ip, user_agent.original
```

Signals of success (route to `web-application-incident`): 200 responses with response size far above the
route baseline, 500 errors containing DB/stack traces followed by 200s from the same client, time-based
payloads with response times matching the sleep value, or outbound connections from the app host to the
payload's callback domain.
