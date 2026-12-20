# LLM application incident: query pack

LLM telemetry has no standard schema yet. Table and field names below are **examples** (custom tables for
gateway/app logs, OpenTelemetry GenAI-style attributes, Sentinel/Splunk/Elastic defaults). **Validate every
table, index and field name against your local schema before running.** Replace `<…>` placeholders.

## 1. Reconstruct one session (turn-level timeline)

**KQL (Sentinel, custom table)**
```kql
LLMGateway_CL
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where SessionId == "<session_id>"
| project TimeGenerated, SessionId, Turn, Role, UserId, Model, ToolName, ToolArgs, GuardrailAction,
          RetrievedDocIds, PromptTokens, CompletionTokens
| order by TimeGenerated asc
```

**SPL**
```spl
index=llm sourcetype=llm:gateway session_id="<session_id>" earliest="<start>" latest="<end>"
| table _time session_id turn role user_id model tool_name tool_args guardrail_action retrieved_doc_ids
| sort _time
```

**ES|QL**
```esql
FROM logs-llm*
| WHERE session.id == "<session_id>" AND @timestamp >= "<start>" AND @timestamp <= "<end>"
| KEEP @timestamp, session.id, gen_ai.turn, gen_ai.role, user.id, gen_ai.request.model, gen_ai.tool.name, gen_ai.tool.arguments, guardrail.action
| SORT @timestamp ASC
```

## 2. Sessions with the same payload signature (scope)
Use a short, distinctive fragment of the injection (not the whole payload).

**KQL**
```kql
LLMGateway_CL
| where TimeGenerated > ago(30d)
| where Content has "<signature fragment>" or ToolResult has "<signature fragment>"
| summarize sessions=dcount(SessionId), users=dcount(UserId), first=min(TimeGenerated), last=max(TimeGenerated) by AppId
```

**SPL**
```spl
index=llm earliest=-30d ("<signature fragment>")
| stats dc(session_id) AS sessions dc(user_id) AS users min(_time) AS first max(_time) AS last BY app_id
```

**ES|QL**
```esql
FROM logs-llm*
| WHERE @timestamp > NOW() - 30 days AND (message LIKE "*<signature fragment>*")
| STATS sessions = COUNT_DISTINCT(session.id), users = COUNT_DISTINCT(user.id), first = MIN(@timestamp), last = MAX(@timestamp) BY app.id
```

## 3. Every session that retrieved a suspect document (indirect injection blast radius)

**KQL**
```kql
LLMRetrieval_CL
| where TimeGenerated > ago(90d)
| where DocIds has "<doc_id>"
| summarize sessions=make_set(SessionId, 500), users=dcount(UserId), first=min(TimeGenerated) by Index
```

**SPL**
```spl
index=llm sourcetype=llm:retrieval doc_ids="*<doc_id>*" earliest=-90d
| stats values(session_id) AS sessions dc(user_id) AS users min(_time) AS first BY index_name
```

**ES|QL**
```esql
FROM logs-llm-retrieval*
| WHERE @timestamp > NOW() - 90 days AND retrieval.doc_ids == "<doc_id>"
| STATS sessions = COUNT_DISTINCT(session.id), users = COUNT_DISTINCT(user.id), first = MIN(@timestamp) BY retrieval.index
```

## 4. Unusual tool calls by the agent (excessive agency)
Write/egress tools per day vs baseline; spikes and first-seen tool+target pairs.

**KQL**
```kql
let baseline = LLMGateway_CL | where TimeGenerated between (ago(30d) .. ago(1d)) | where isnotempty(ToolName)
    | summarize by ToolName, Target = tostring(parse_json(ToolArgs).to);
LLMGateway_CL
| where TimeGenerated > ago(1d) and isnotempty(ToolName)
| extend Target = tostring(parse_json(ToolArgs).to)
| join kind=leftanti baseline on ToolName, Target
| project TimeGenerated, SessionId, UserId, ToolName, Target, ToolArgs
```

**SPL**
```spl
index=llm tool_name=* earliest=-1d
| spath input=tool_args path=to output=target
| search NOT [ search index=llm tool_name=* earliest=-30d latest=-1d | spath input=tool_args path=to output=target | dedup tool_name target | fields tool_name target ]
| table _time session_id user_id tool_name target tool_args
```

**ES|QL**
```esql
FROM logs-llm*
| WHERE @timestamp > NOW() - 30 days AND gen_ai.tool.name IS NOT NULL
| EVAL recent = @timestamp > NOW() - 1 day
| STATS first_seen = MIN(@timestamp), calls_24h = SUM(CASE(recent, 1, 0)) BY gen_ai.tool.name, tool.target
| WHERE first_seen > NOW() - 1 day
```

## 5. Exfiltration via rendered markdown / URL tools (egress from agent runtime or user browsers)
Long query strings to rare domains shortly after an assistant response.

**KQL (proxy)**
```kql
CommonSecurityLog
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where SourceIP in (<agent_runtime_ips>) or RequestURL has_any ("<suspect domain>")
| extend qlen = strlen(tostring(split(RequestURL, "?")[1]))
| where qlen > 100
| project TimeGenerated, SourceIP, RequestURL, qlen, RequestContext
```

**SPL**
```spl
index=proxy (src_ip IN (<agent_runtime_ips>) OR url="*<suspect domain>*") earliest="<start>" latest="<end>"
| eval qlen=len(mvindex(split(url,"?"),1)) | where qlen>100
| table _time src_ip url qlen http_referrer
```

**ES|QL**
```esql
FROM logs-proxy*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND source.ip IN (<agent_runtime_ips>)
| EVAL qlen = LENGTH(url.query)
| WHERE qlen > 100
| KEEP @timestamp, source.ip, url.full, qlen, http.request.referrer
```

## 6. Actions by the agent identity in downstream systems

**KQL (Entra / Azure)**
```kql
union AuditLogs, AzureActivity
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where tostring(InitiatedBy) has "<agent app id or SP name>" or Caller == "<agent identity>"
| project TimeGenerated, OperationName, Result, InitiatedBy, Caller, TargetResources
```

**SPL (AWS CloudTrail)**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.arn="*<agent role>*" earliest="<start>" latest="<end>"
| stats count values(errorCode) BY eventSource eventName
```

**ES|QL (CloudTrail via Elastic integration)**
```esql
FROM logs-aws.cloudtrail*
| WHERE @timestamp >= "<start>" AND aws.cloudtrail.user_identity.arn LIKE "*<agent role>*"
| STATS calls = COUNT(*) BY event.provider, event.action, event.outcome
```

## 7. Guardrail hits by user/IP (jailbreak campaign)

**KQL**
```kql
LLMGateway_CL
| where TimeGenerated > ago(7d) and GuardrailAction in ("blocked","flagged")
| summarize hits=count(), categories=make_set(GuardrailCategory), sessions=dcount(SessionId) by UserId, ClientIp
| where hits >= 5 | order by hits desc
```

**SPL**
```spl
index=llm guardrail_action IN ("blocked","flagged") earliest=-7d
| stats count AS hits values(guardrail_category) AS categories dc(session_id) AS sessions BY user_id client_ip
| where hits>=5 | sort - hits
```

**ES|QL**
```esql
FROM logs-llm*
| WHERE @timestamp > NOW() - 7 days AND guardrail.action IN ("blocked", "flagged")
| STATS hits = COUNT(*), sessions = COUNT_DISTINCT(session.id) BY user.id, client.ip
| WHERE hits >= 5 | SORT hits DESC
```
