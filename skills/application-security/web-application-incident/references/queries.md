# Web application incident query pack

Table and field names are **examples** (Azure WAF/App Gateway and Defender XDR in Sentinel, Splunk CIM Web
and Endpoint, Elastic ECS). **Validate every field name and index against your local schema before running.**
Replace `<…>`. Default window: first signal − 14 days → now.

## 1. Allowed attack requests with anomalous responses (step 3)

**KQL (App Gateway access + WAF logs)**
```kql
let attackers = AzureDiagnostics
  | where TimeGenerated > ago(14d) and Category == "ApplicationGatewayFirewallLog" and hostname_s == "<host>"
  | distinct clientIp_s;
AzureDiagnostics
| where TimeGenerated > ago(14d) and Category == "ApplicationGatewayAccessLog" and host_s == "<host>"
| where clientIP_s in (attackers)
| summarize reqs=count(), ok=countif(httpStatus_d == 200), err5xx=countif(httpStatus_d >= 500),
            max_bytes=max(sentBytes_d), p50_bytes=percentile(sentBytes_d, 50) by clientIP_s, requestUri_s
| where ok > 0
| order by max_bytes desc
```

**SPL**
```spl
index=waf earliest=-14d dest="<host>" | stats count by src_ip | fields src_ip
| join type=inner src_ip [ search index=web earliest=-14d dest="<host>"
  | stats count as reqs count(eval(status=200)) as ok count(eval(status>=500)) as err5xx max(bytes_out) as max_bytes
          median(bytes_out) as p50 by src_ip uri_path ]
| where ok>0 | sort - max_bytes
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 14 days AND url.domain == "<host>" AND source.ip IN (<attacker_ips>)
| STATS reqs = COUNT(*), ok = COUNT(CASE(http.response.status_code == 200, 1, null)),
        err5xx = COUNT(CASE(http.response.status_code >= 500, 1, null)),
        max_bytes = MAX(http.response.body.bytes), p50 = MEDIAN(http.response.body.bytes)
    BY source.ip, url.path
| WHERE ok > 0 | SORT max_bytes DESC
```

## 2. Web server process spawning shells / recon (step 5)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(14d) and DeviceName in~ (<web_servers>)
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd","apache2","nginx","php-fpm","php-cgi.exe","java","java.exe","tomcat","node","node.exe")
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","sh","bash","dash","whoami.exe","whoami","id","uname","net.exe","curl","wget","certutil.exe","nslookup.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
```

**SPL**
```spl
index=edr earliest=-14d dest IN (<web_servers>) parent_process_name IN (w3wp.exe,httpd,apache2,nginx,php-fpm,java,java.exe,node)
  process_name IN (cmd.exe,powershell.exe,sh,bash,whoami.exe,whoami,id,uname,net.exe,curl,wget,certutil.exe)
| table _time dest parent_process_name process user
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 14 days AND host.name IN (<web_servers>)
  AND process.parent.name IN ("w3wp.exe","httpd","apache2","nginx","php-fpm","java","java.exe","node")
  AND process.name IN ("cmd.exe","powershell.exe","sh","bash","whoami.exe","whoami","id","uname","curl","wget","certutil.exe")
| KEEP @timestamp, host.name, process.parent.name, process.command_line, user.name
```

## 3. Script files created in web roots (webshell candidates)

**KQL**
```kql
DeviceFileEvents
| where Timestamp > ago(14d) and DeviceName in~ (<web_servers>) and ActionType in ("FileCreated","FileModified")
| where FolderPath has_any ("inetpub","wwwroot","htdocs","/var/www","webapps","wp-content")
| where FileName matches regex @"(?i)\.(aspx|ashx|asmx|asp|jsp|jspx|php\d?|phtml|war|cshtml)$"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
```

**SPL**
```spl
index=edr earliest=-14d dest IN (<web_servers>) action IN (created,modified)
  (file_path="*inetpub*" OR file_path="*wwwroot*" OR file_path="*/var/www*" OR file_path="*webapps*")
| regex file_name="(?i)\.(aspx|ashx|asmx|asp|jsp|jspx|php\d?|phtml|war)$"
| table _time dest file_path file_name file_hash process_name
```

**ES|QL**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 14 days AND host.name IN (<web_servers>) AND event.action IN ("creation","modification")
  AND file.extension IN ("aspx","ashx","asmx","asp","jsp","jspx","php","phtml","war")
  AND (file.path LIKE "*wwwroot*" OR file.path LIKE "*/var/www*" OR file.path LIKE "*webapps*" OR file.path LIKE "*htdocs*")
| KEEP @timestamp, host.name, file.path, file.hash.sha256, process.name
```

## 4. Requests to a webshell path: who used it and when

**KQL (IIS)**
```kql
W3CIISLog
| where TimeGenerated > ago(30d) and csUriStem =~ "<webshell path>"
| summarize first=min(TimeGenerated), last=max(TimeGenerated), n=count(), methods=make_set(csMethod), statuses=make_set(scStatus) by cIP, csUserAgent
```

**SPL**
```spl
index=web earliest=-30d uri_path="<webshell path>"
| stats min(_time) as first max(_time) as last count values(http_method) values(status) by src_ip http_user_agent
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND url.path == "<webshell path>"
| STATS first = MIN(@timestamp), last = MAX(@timestamp), n = COUNT(*), statuses = VALUES(http.response.status_code)
    BY source.ip, user_agent.original
```

## 5. DB audit: app account touching metadata or bulk reads (if DB audit is in the SIEM)

**KQL (Azure SQL auditing)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(14d) and Category == "SQLSecurityAuditEvents" and server_principal_name_s == "<app_db_user>"
| where statement_s has_any ("information_schema","sys.tables","sys.columns","xp_cmdshell","OPENROWSET") or affected_rows_d > <row_threshold>
| project TimeGenerated, client_ip_s, statement_s, affected_rows_d, succeeded_s
```

**SPL**
```spl
index=db earliest=-14d user="<app_db_user>"
  (query="*information_schema*" OR query="*pg_catalog*" OR query="*xp_cmdshell*" OR query="*INTO OUTFILE*" OR rows_returned><row_threshold>)
| table _time src query rows_returned
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 14 days AND user.name == "<app_db_user>" AND event.category == "database"
  AND (db.statement LIKE "*information_schema*" OR db.statement LIKE "*pg_catalog*" OR db.statement LIKE "*xp_cmdshell*")
| KEEP @timestamp, source.ip, db.statement
```

## 6. Credential stuffing success (app login logs)

**KQL (custom app log table)**
```kql
AppLogins_CL
| where TimeGenerated > ago(7d)
| summarize attempts=count(), users=dcount(username_s), success=countif(result_s == "success") by client_ip_s, bin(TimeGenerated, 10m)
| where users > 20 and success > 0
```

**SPL**
```spl
index=app sourcetype=app:auth earliest=-7d
| bin _time span=10m
| stats count as attempts dc(user) as users count(eval(action="success")) as success by src_ip _time
| where users>20 AND success>0
```

**ES|QL**
```esql
FROM logs-app.auth-*
| WHERE @timestamp > NOW() - 7 days
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS attempts = COUNT(*), users = COUNT_DISTINCT(user.name),
        success = COUNT(CASE(event.outcome == "success", 1, null)) BY source.ip, bucket
| WHERE users > 20 AND success > 0
```
