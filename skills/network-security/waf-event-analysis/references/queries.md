# WAF event analysis query pack

Same logic in several dialects. Table and field names are **examples**: Azure WAF on Application Gateway/Front Door
(`AzureDiagnostics` or resource-specific `AGWFirewallLogs`), AWS WAF (`aws:waf` / `AWSWAF`), Cloudflare and other
WAAP exports, ModSecurity/CRS, Splunk CIM `Web`, Elastic ECS (`url.*`, `http.*`, `user_agent.original`).
**Validate every field name and index against your local schema before running.** Placeholders: `<host>`, `<ip>`, `<path>`, `<rule_id>`.

## Q1. Campaign grouping: who is attacking what (workflow step 2)

**KQL (Azure WAF, AzureDiagnostics)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(24h)
| where Category in ("ApplicationGatewayFirewallLog", "FrontDoorWebApplicationFirewallLog")
| extend client = coalesce(clientIp_s, clientIP_s), rule = coalesce(ruleId_s, ruleName_s), act = action_s,
         path = requestUri_s
| summarize requests = count(), paths = dcount(path), rules = make_set(rule, 20), hosts = dcount(hostname_s),
            blocked = countif(act in~ ("Blocked", "Block")), first = min(TimeGenerated), last = max(TimeGenerated)
    by client
| extend blocked_pct = round(100.0 * blocked / requests, 1), duration_min = datetime_diff('minute', last, first)
| order by requests desc
```

**SPL (CIM Web / WAF sourcetypes)**
```spl
index=waf earliest=-24h
| eval client=coalesce(src, src_ip, clientIp, httpRequest.clientIp), rule=coalesce(signature_id, rule_id, terminatingRuleId)
| stats count AS requests dc(uri_path) AS paths dc(dest) AS hosts values(rule) AS rules
        count(eval(action IN ("blocked","block","BLOCK"))) AS blocked
        values(http_user_agent) AS ua min(_time) AS first max(_time) AS last BY client
| eval blocked_pct=round(100*blocked/requests,1), duration_min=round((last-first)/60,0)
| sort - requests
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours AND event.module IN ("aws", "azure", "modsecurity", "cloudflare") AND event.category == "web"
| STATS requests = COUNT(*), paths = COUNT_DISTINCT(url.path), hosts = COUNT_DISTINCT(url.domain),
        rules = VALUES(rule.id), uas = VALUES(user_agent.original),
        first = MIN(@timestamp), last = MAX(@timestamp) BY source.ip
| SORT requests DESC
| LIMIT 200
```
Repeat grouping by `tls.client.ja4` / JA3 and by `source.as.number` to catch rotating-IP actors.

## Q2. Attack requests the WAF did NOT block (detect mode, logged, challenge passed)

**KQL (AWS WAF in Sentinel, `AWSWAF` table where available)**
```kql
AWSWAF
| where TimeGenerated > ago(24h)
| where Action in ("ALLOW", "COUNT") and isnotempty(NonTerminatingMatchingRules)   // counted rule matches, request allowed
| project TimeGenerated, ClientIp, HttpRequestCountry = Country, Uri, Args, HttpMethod, NonTerminatingMatchingRules, RequestId
```

**SPL**
```spl
index=waf earliest=-24h (action="allowed" OR action="ALLOW" OR action="COUNT" OR action="Detected" OR action="log")
  (rule_id=* OR nonTerminatingMatchingRules{}.ruleId=*)
| table _time src uri_path uri_query http_method http_user_agent rule_id action request_id
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours AND event.category == "web"
  AND event.action IN ("allow", "allowed", "count", "detected", "log") AND rule.id IS NOT NULL
| KEEP @timestamp, source.ip, url.domain, url.path, url.query, http.request.method, user_agent.original, rule.id, event.action
| SORT @timestamp
```

## Q3. Origin correlation: response code and size vs endpoint baseline (outcome step)

**KQL (IIS/W3C in `W3CIISLog`; adapt for nginx/Apache custom tables)**
```kql
let attacker = "<ip>";
let ep = "<path>";
let baseline = W3CIISLog
    | where TimeGenerated between (ago(7d) .. ago(1d)) and csUriStem == ep and scStatus between (200 .. 299)
    | summarize med_bytes = percentile(scBytes, 50), p99_bytes = percentile(scBytes, 99), med_ms = percentile(TimeTaken, 50);
W3CIISLog
| where TimeGenerated > ago(2d) and cIP == attacker and csUriStem == ep
| extend dummy = 1 | join kind=inner (baseline | extend dummy = 1) on dummy
| project TimeGenerated, csMethod, csUriQuery, scStatus, scBytes, TimeTaken, med_bytes, p99_bytes, med_ms
| extend size_ratio = round(todouble(scBytes) / med_bytes, 1), slow = TimeTaken > med_ms + 4000
```

**SPL**
```spl
index=web sourcetype IN (access_combined, iis, nginx:plus:access) uri_path="<path>" earliest=-7d latest=-1d status>=200 status<300
| stats median(bytes) AS med_bytes perc99(bytes) AS p99_bytes median(response_time) AS med_rt
| appendcols [ search index=web uri_path="<path>" clientip="<ip>" earliest=-2d
    | table _time method uri_query status bytes response_time ]
| filldown med_bytes p99_bytes med_rt
| eval size_ratio=round(bytes/med_bytes,1), slow=if(response_time > med_rt + 4000, 1, 0)
```

**ES|QL**
```esql
FROM logs-nginx*, logs-apache*, logs-iis*
| WHERE @timestamp > NOW() - 2 days AND source.ip == "<ip>" AND url.path == "<path>"
| KEEP @timestamp, http.request.method, url.query, http.response.status_code, http.response.body.bytes, event.duration
| SORT @timestamp
```
Baseline separately: `STATS med = MEDIAN(http.response.body.bytes), mad = MEDIAN_ABSOLUTE_DEVIATION(http.response.body.bytes) BY url.path` over 7 d.

## Q4. Out-of-band callbacks from app servers (JNDI, SSRF, blind RCE)

**KQL (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(2d)
| where DeviceName in~ (<app_server_list>)
| where RemotePort in (389, 636, 1389, 1099, 53) or RemoteUrl has_any ("oast.", "interact.sh", "burpcollaborator.net", "dnslog.cn", "canarytokens", "requestbin", "pipedream.net")
| where RemoteIPType == "Public"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
```

**SPL**
```spl
(index=dns OR index=proxy OR index=firewall) earliest=-2d src IN (<app_server_list>)
  (dest_port IN (389,636,1389,1099) OR query IN ("*.oast.*","*interact.sh","*burpcollaborator.net","*dnslog.cn") OR url IN ("*interact.sh*","*burpcollaborator.net*"))
| table _time src dest dest_port query url app
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 2 days AND host.name IN (<app_server_list>)
  AND (destination.port IN (389, 636, 1389, 1099)
       OR dns.question.name LIKE "*interact.sh" OR dns.question.name LIKE "*burpcollaborator.net"
       OR dns.question.name LIKE "*.oast.*" OR dns.question.name LIKE "*dnslog.cn")
| KEEP @timestamp, host.name, process.name, destination.ip, destination.port, dns.question.name
```

## Q5. Web server process spawning shells (host-side success evidence)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(2d)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "nginx.exe", "tomcat9.exe", "java.exe", "php-cgi.exe", "node.exe", "php-fpm", "java", "httpd", "nginx", "node")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe", "certutil.exe", "bitsadmin.exe", "whoami.exe", "net.exe", "sh", "bash", "dash", "curl", "wget", "nc", "python", "python3", "perl")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
```

**SPL (Sysmon EID 1 / Linux auditd normalized to CIM Endpoint)**
```spl
| tstats summariesonly=t count values(Processes.process) AS cmd FROM datamodel=Endpoint.Processes
  WHERE earliest=-2d Processes.parent_process_name IN ("w3wp.exe","httpd*","nginx*","tomcat*","java*","php*","node*")
    Processes.process_name IN ("cmd.exe","powershell.exe","pwsh.exe","certutil.exe","whoami.exe","sh","bash","dash","curl","wget","nc","python*","perl")
  BY Processes.dest Processes.parent_process_name Processes.process_name
```

**EQL (Elastic)**
```eql
process where event.type == "start" and
  process.parent.name : ("w3wp.exe", "httpd*", "nginx*", "tomcat*", "java*", "php*", "node*") and
  process.name : ("cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "whoami.exe", "sh", "bash", "dash", "curl", "wget", "nc", "python*", "perl")
```
Expected exceptions: application-specific helpers (ImageMagick `convert`, `git` in CI portals, PDF renderers). Baseline them per app before alerting.

## Q6. Credential stuffing signal

**KQL (Front Door / App Gateway logs)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(1h) and Category == "FrontDoorAccessLog"
| where requestUri_s has_any ("/login", "/signin", "/oauth/token", "/api/auth")
| summarize attempts = count(), fails = countif(httpStatusCode_s in ("401", "403")), ips = dcount(clientIp_s)
    by bin(TimeGenerated, 5m), userAgent_s
| extend fail_ratio = round(todouble(fails) / attempts, 2)
| where attempts > 200 and fail_ratio > 0.8
```

**SPL**
```spl
index=web earliest=-1h uri_path IN ("/login","/signin","/oauth/token","/api/auth") http_method=POST
| bin _time span=5m
| stats count AS attempts count(eval(status IN (401,403))) AS fails dc(clientip) AS ips BY _time http_user_agent
| eval fail_ratio=round(fails/attempts,2) | where attempts>200 AND fail_ratio>0.8
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 1 hour AND http.request.method == "POST"
  AND url.path IN ("/login", "/signin", "/oauth/token", "/api/auth")
| EVAL fail = CASE(http.response.status_code IN (401, 403), 1, 0)
| STATS attempts = COUNT(*), fails = SUM(fail), ips = COUNT_DISTINCT(source.ip) BY bucket = BUCKET(@timestamp, 5 minutes), user_agent.original
| EVAL fail_ratio = fails / attempts
| WHERE attempts > 200 AND fail_ratio > 0.8
```
Thresholds are starting points; set them from the endpoint's normal login volume. Successful logins (`200/302`) from the same clusters go to `identity-compromise-investigation`.

## Sigma: Log4Shell-style JNDI lookup in web requests

```yaml
title: JNDI Lookup Pattern In Web Request
id: 2d77f723-d69e-41a6-b523-094adba80935
status: experimental
description: Detects JNDI lookup strings (Log4Shell CVE-2021-44228 and obfuscations) in URI, user agent or referrer of web/WAF logs.
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2021-44228
logsource:
  category: webserver
detection:
  selection:
    - cs-uri-query|contains: ['${jndi:', '${${', '${lower:', '${upper:', '${::-j}', '%24%7Bjndi']
    - cs-user-agent|contains: ['${jndi:', '${${', '${lower:', '${::-j}']
    - cs-referer|contains: ['${jndi:', '${${']
  condition: selection
falsepositives:
  - Authorized vulnerability scanners (validate against scan windows)
level: high
tags:
  - attack.initial-access
  - attack.t1190
```

## Sigma: web server spawning a shell (host-side success)

```yaml
title: Web Server Process Spawning Command Shell
id: 427628fd-5863-43ae-aea2-a26666ba095a
status: experimental
description: Web server or application runtime spawning a shell or LOLBin, typical after successful RCE or web shell use.
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith: ['\w3wp.exe', '\httpd.exe', '\nginx.exe', '\tomcat9.exe', '\php-cgi.exe']
  selection_child:
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\certutil.exe', '\whoami.exe', '\bitsadmin.exe']
  condition: selection_parent and selection_child
falsepositives:
  - Application-specific helpers launched by design (document converters, backup scripts); baseline per server
level: high
tags:
  - attack.persistence
  - attack.t1505.003
  - attack.execution
  - attack.t1059
```
(Generate fresh UUIDs for `id` when importing these rules into your repository.)
