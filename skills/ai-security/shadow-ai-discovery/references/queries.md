# Shadow AI discovery: query pack

Table and field names are **examples** (Sentinel `CommonSecurityLog`/Defender XDR, Splunk CIM `Web`, Elastic
ECS). **Validate every field and index against your local schema before running.** Replace `<…>`.
Put the domain list from `ai-service-catalog.md` in a lookup / watchlist (`ai_services` with columns
`domain, service, kind (ui|api), status`) rather than inline lists.

## 1. Web usage per AI service (users, volume, uploads)

**KQL (Sentinel, CEF proxy)**
```kql
let ai = _GetWatchlist('ai_services') | project domain = tostring(SearchKey), service, kind, status;
CommonSecurityLog
| where TimeGenerated > ago(30d)
| extend host = tolower(DestinationHostName)
| join kind=inner (ai) on $left.host == $right.domain
| summarize users=dcount(SourceUserName), requests=count(), bytes_out=sum(SentBytes),
            posts=countif(RequestMethod == "POST"), first=min(TimeGenerated), last=max(TimeGenerated)
            by service, kind, status
| order by users desc
```
(Watchlist joins match exact hostnames; add a `has` match or a parent-domain column for subdomains.)

**SPL (CIM Web)**
```spl
| tstats summariesonly=t dc(Web.user) AS users count AS requests sum(Web.bytes_out) AS bytes_out
    FROM datamodel=Web WHERE earliest=-30d BY Web.dest Web.http_method
| rename Web.* AS *
| lookup ai_services domain AS dest OUTPUT service kind status
| where isnotnull(service)
| stats sum(users) AS users sum(requests) AS requests sum(bytes_out) AS bytes_out
        sum(eval(if(http_method="POST",requests,0))) AS posts BY service kind status
| sort - users
```
(`sum(users)` over split rows overcounts; rerun without the method split for exact distinct users.)

**ES|QL**
```esql
FROM logs-proxy*
| WHERE @timestamp > NOW() - 30 days
| ENRICH ai_services ON url.domain WITH service, kind, status
| WHERE service IS NOT NULL
| STATS users = COUNT_DISTINCT(user.name), requests = COUNT(*), bytes_out = SUM(http.request.bytes),
        posts = SUM(CASE(http.request.method == "POST", 1, 0)) BY service, kind, status
| SORT users DESC
```
(`ENRICH` needs an enrich policy built from the `ai_services` index.)

## 2. Per-department breakdown and heavy uploaders (aggregate first)

**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > ago(30d) and RequestMethod == "POST"
| where DestinationHostName has_any (dynamic(["chatgpt.com","claude.ai","gemini.google.com","perplexity.ai","chat.deepseek.com"]))
| summarize upload_mb = sum(SentBytes)/1048576.0 by SourceUserName, DestinationHostName
| join kind=leftouter (IdentityInfo | summarize arg_max(TimeGenerated, Department) by AccountUPN) on $left.SourceUserName == $right.AccountUPN
| summarize users=dcount(SourceUserName), heavy_users=dcountif(SourceUserName, upload_mb > 50), total_mb=sum(upload_mb) by Department, DestinationHostName
```

**SPL**
```spl
index=proxy http_method=POST earliest=-30d [| inputlookup ai_services | where kind="ui" | rename domain AS dest | fields dest]
| stats sum(bytes_out) AS b BY user dest | eval upload_mb=round(b/1048576,1)
| lookup identities identity AS user OUTPUT bunit AS department
| stats dc(user) AS users dc(eval(if(upload_mb>50,user,null()))) AS heavy_users sum(upload_mb) AS total_mb BY department dest
```

**ES|QL**
```esql
FROM logs-proxy*
| WHERE @timestamp > NOW() - 30 days AND http.request.method == "POST"
  AND url.domain IN ("chatgpt.com", "claude.ai", "gemini.google.com", "perplexity.ai", "chat.deepseek.com")
| STATS upload_mb = SUM(http.request.bytes) / 1048576.0 BY user.name, url.domain
| STATS users = COUNT_DISTINCT(user.name), heavy_users = SUM(CASE(upload_mb > 50, 1, 0)), total_mb = SUM(upload_mb) BY url.domain
```

## 3. AI API traffic from servers / CI (non-browser)

**KQL (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("api.openai.com","api.anthropic.com","generativelanguage.googleapis.com","openai.azure.com","api.mistral.ai","api.groq.com","api.x.ai","api.deepseek.com","openrouter.ai","api-inference.huggingface.co")
| where InitiatingProcessFileName !in~ ("chrome.exe","msedge.exe","firefox.exe","safari","brave.exe")
| summarize conns=count(), first=min(Timestamp), last=max(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, RemoteUrl
```

**SPL**
```spl
index=firewall OR index=proxy earliest=-30d (dest_host IN ("api.openai.com","api.anthropic.com","generativelanguage.googleapis.com","api.mistral.ai","api.groq.com","api.x.ai","api.deepseek.com","openrouter.ai") OR dest_host="*.openai.azure.com")
| lookup asset_lookup ip AS src_ip OUTPUT category owner
| where NOT match(category,"(?i)workstation|laptop")
| stats count min(_time) AS first max(_time) AS last BY src_ip owner dest_host
```

**ES|QL**
```esql
FROM logs-endpoint.events.network*
| WHERE @timestamp > NOW() - 30 days
  AND destination.domain IN ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai", "api.groq.com", "api.x.ai", "api.deepseek.com", "openrouter.ai")
  AND NOT process.name IN ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe")
| STATS conns = COUNT(*) BY host.name, process.name, user.name, destination.domain
```

## 4. Desktop apps, local runtimes and extensions on endpoints

**KQL (Defender XDR)**
```kql
union
 (DeviceProcessEvents | where Timestamp > ago(30d)
   | where FileName in~ ("ollama.exe","ollama","LM Studio.exe","lms.exe","ChatGPT.exe","Claude.exe","Cursor.exe","Windsurf.exe","jan.exe","llama-server","llama-server.exe")
   | summarize hosts=dcount(DeviceName) by Item=FileName, Type="process"),
 (DeviceNetworkEvents | where Timestamp > ago(30d) and ActionType == "ListeningConnectionCreated" and LocalPort in (11434, 1234)
   | summarize hosts=dcount(DeviceName) by Item=strcat(InitiatingProcessFileName, ":", LocalPort, " on ", LocalIP), Type="listener"),
 (DeviceTvmBrowserExtensions | summarize hosts=dcount(DeviceId) by Item=ExtensionName, Type=strcat("extension:", ExtensionRisk))
| order by hosts desc
```
(`DeviceTvmBrowserExtensions` requires Defender Vulnerability Management; otherwise use browser management exports.)

**SPL (Sysmon)**
```spl
index=sysmon EventCode=1 earliest=-30d (Image="*\\ollama.exe" OR Image="*\\LM Studio.exe" OR Image="*\\lms.exe" OR Image="*\\ChatGPT.exe" OR Image="*\\Claude.exe" OR Image="*\\Cursor.exe" OR Image="*\\llama-server.exe")
| stats dc(host) AS hosts values(User) AS users BY Image
```

**ES|QL**
```esql
FROM logs-endpoint.events.process*
| WHERE @timestamp > NOW() - 30 days
  AND process.name IN ("ollama", "ollama.exe", "LM Studio.exe", "lms.exe", "ChatGPT.exe", "Claude.exe", "Cursor.exe", "llama-server", "llama-server.exe")
| STATS hosts = COUNT_DISTINCT(host.name) BY process.name
```
Extension inventory without a TVM product: collect `manifest.json` from Chrome/Edge `Extensions` folders
via `edr.collect_artifacts` or osquery `chrome_extensions` table (`SELECT name, identifier, permissions FROM chrome_extensions;`).

## 5. OAuth consents to AI-related apps

**KQL (Entra AuditLogs)**
```kql
AuditLogs
| where TimeGenerated > ago(90d) and OperationName == "Consent to application"
| extend app = tostring(TargetResources[0].displayName), user = tostring(InitiatedBy.user.userPrincipalName)
| extend scopes = tostring(TargetResources[0].modifiedProperties)
| where app matches regex @"(?i)(ai|gpt|copilot|assistant|notetaker|note taker|otter|fireflies|summar|writer)"
| summarize consents=dcount(user), scopes=make_set(scopes, 5), first=min(TimeGenerated) by app
```

**SPL**
```spl
index=o365 sourcetype="o365:management:activity" Operation="Consent to application." earliest=-90d
| spath path=ObjectId output=app
| regex app="(?i)(ai|gpt|copilot|assistant|notetaker|otter|fireflies|summar|writer)"
| stats dc(UserId) AS consents min(_time) AS first BY app
```

**ES|QL**
```esql
FROM logs-azure.auditlogs*
| WHERE @timestamp > NOW() - 90 days AND azure.auditlogs.operation_name == "Consent to application"
| EVAL app = azure.auditlogs.properties.target_resources.0.display_name
| WHERE app RLIKE ".*([Aa][Ii]|GPT|gpt|[Cc]opilot|[Aa]ssistant|[Nn]ote ?taker|[Ss]ummar).*"
| STATS consents = COUNT_DISTINCT(user.name) BY app
```
The name regex is noisy ("ai" matches many words): review results; better, maintain an allow/deny list of app IDs.

## 6. DLP hits to AI destinations

**KQL (Purview / Defender)**
```kql
CloudAppEvents
| where Timestamp > ago(30d) and ActionType has "DlpRuleMatch"
| where tostring(RawEventData.TargetDomain) has_any ("chatgpt.com","claude.ai","gemini.google.com","perplexity.ai","deepseek.com")
| summarize hits=count(), users=dcount(AccountId) by Domain=tostring(RawEventData.TargetDomain), Policy=tostring(RawEventData.PolicyName)
```

**SPL**
```spl
index=dlp earliest=-30d [| inputlookup ai_services | rename domain AS dest | fields dest]
| stats count AS hits dc(user) AS users values(policy) AS policies BY dest
```

**ES|QL**
```esql
FROM logs-dlp*
| WHERE @timestamp > NOW() - 30 days AND destination.domain IN ("chatgpt.com", "claude.ai", "gemini.google.com", "perplexity.ai", "chat.deepseek.com")
| STATS hits = COUNT(*), users = COUNT_DISTINCT(user.name) BY destination.domain, rule.name
```
