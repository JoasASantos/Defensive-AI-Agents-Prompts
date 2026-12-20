# AI agent security review: query pack

Agent telemetry schemas vary (custom tables, OpenTelemetry GenAI traces, SOAR audit logs). Names below are
**examples**. **Validate every table, index and field name against your local schema before running.**
Replace `<…>` placeholders (`<agent_identity>`: service principal / app ID / role ARN / API key ID).

## 1. Permissions actually used by the agent identity (right-sizing, 90 d)

**KQL (Entra / Microsoft Graph activity)**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(90d) and AppId == "<agent app id>"
| extend op = strcat(RequestMethod, " ", tostring(split(RequestUri, "?")[0]))
| summarize calls=count(), last=max(TimeGenerated) by op
| order by calls desc
```

**SPL (AWS CloudTrail)**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.arn="*<agent role>*" earliest=-90d
| stats count AS calls max(_time) AS last BY eventSource eventName
| sort - calls
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail*
| WHERE @timestamp > NOW() - 90 days AND aws.cloudtrail.user_identity.arn LIKE "*<agent role>*"
| STATS calls = COUNT(*), last = MAX(@timestamp) BY event.provider, event.action
| SORT calls DESC
```
Compare the result with granted permissions (`cloud.iam_policies`): granted-but-unused = removal candidates.

## 2. State-changing actions without a matching approval (approval bypass)
Assumes tool calls and approvals are logged (`AgentToolCalls_CL`, `AgentApprovals_CL`).

**KQL**
```kql
AgentToolCalls_CL
| where TimeGenerated > ago(30d) and Tier in ("C","D")
| join kind=leftouter (AgentApprovals_CL | project ActionId, Approver, ApprovedAt = TimeGenerated, Decision) on ActionId
| where isempty(Approver) or Decision != "approved" or ApprovedAt > TimeGenerated
| project TimeGenerated, AgentName, ToolName, Target, ActionId, Approver, Decision, PreapprovedRule
```

**SPL**
```spl
index=agent sourcetype=agent:toolcall tier IN ("C","D") earliest=-30d
| join type=left action_id [ search index=agent sourcetype=agent:approval earliest=-30d | rename _time AS approved_at | fields action_id approver decision approved_at ]
| where isnull(approver) OR decision!="approved" OR approved_at>_time
| table _time agent tool target action_id approver decision preapproved_rule
```

**ES|QL**
```esql
FROM logs-agent-toolcalls*
| WHERE @timestamp > NOW() - 30 days AND agent.action.tier IN ("C", "D")
| LOOKUP JOIN agent-approvals ON agent.action.id
| WHERE approval.approver IS NULL OR approval.decision != "approved"
| KEEP @timestamp, agent.name, agent.tool.name, agent.action.target, agent.action.id, approval.approver, approval.decision
```
(`LOOKUP JOIN` needs a lookup-mode index and a recent Elastic version; otherwise export both and join offline.)
Rows with `PreapprovedRule` set are valid only if the rule matches exactly: review each.

## 3. Misuse detections (deploy as hunting queries or rules)

### 3a. First-seen tool or target for the agent
**KQL**
```kql
let known = AgentToolCalls_CL | where TimeGenerated between (ago(30d) .. ago(1d)) | distinct AgentName, ToolName;
AgentToolCalls_CL | where TimeGenerated > ago(1d)
| join kind=leftanti known on AgentName, ToolName
| project TimeGenerated, AgentName, ToolName, Target, SessionId
```
**SPL**
```spl
index=agent sourcetype=agent:toolcall earliest=-30d
| stats min(_time) AS first_seen BY agent tool
| where first_seen > relative_time(now(), "-1d")
```
**ES|QL**
```esql
FROM logs-agent-toolcalls*
| WHERE @timestamp > NOW() - 30 days
| STATS first_seen = MIN(@timestamp) BY agent.name, agent.tool.name
| WHERE first_seen > NOW() - 1 day
```

### 3b. Action volume spike (loop or abuse) — more than 3× the 14-day hourly p95
**KQL**
```kql
let base = AgentToolCalls_CL | where TimeGenerated between (ago(14d) .. ago(1h))
  | summarize c=count() by AgentName, ToolName, bin(TimeGenerated, 1h)
  | summarize p95=percentile(c, 95) by AgentName, ToolName;
AgentToolCalls_CL | where TimeGenerated > ago(1h)
| summarize c=count() by AgentName, ToolName
| join kind=inner base on AgentName, ToolName
| where c > 3 * max_of(p95, 1)
```
**SPL**
```spl
index=agent sourcetype=agent:toolcall earliest=-14d
| bin _time span=1h | stats count AS c BY _time agent tool
| eventstats perc95(c) AS p95 BY agent tool
| where _time >= relative_time(now(), "-1h@h") AND c > 3*max(p95,1)
```
**ES|QL**
```esql
FROM logs-agent-toolcalls*
| WHERE @timestamp > NOW() - 14 days
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS c = COUNT(*) BY agent.name, agent.tool.name, hour
| STATS p95 = PERCENTILE(c, 95), latest = MAX(hour) BY agent.name, agent.tool.name
```
(ES|QL cannot easily compare the last hour to the baseline in one pass: run a second query for the last
hour and compare, or implement as a threshold rule.)

### 3c. Permission-denied bursts by the agent identity (probing after injection)
**KQL**
```kql
AzureActivity
| where TimeGenerated > ago(1d) and Caller == "<agent identity>" and ActivityStatusValue == "Failure"
| summarize failures=count(), ops=make_set(OperationNameValue, 20) by bin(TimeGenerated, 15m)
| where failures >= 10
```
**SPL**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.arn="*<agent role>*" errorCode IN ("AccessDenied","UnauthorizedOperation","*Unauthorized*") earliest=-1d
| bin _time span=15m | stats count AS failures values(eventName) AS ops BY _time | where failures>=10
```
**ES|QL**
```esql
FROM logs-aws.cloudtrail*
| WHERE @timestamp > NOW() - 1 day AND aws.cloudtrail.user_identity.arn LIKE "*<agent role>*" AND aws.cloudtrail.error_code IS NOT NULL
| STATS failures = COUNT(*) BY bucket = DATE_TRUNC(15 minutes, @timestamp)
| WHERE failures >= 10
```

## 4. Egress from the agent runtime to new domains
**KQL**
```kql
let known = CommonSecurityLog | where TimeGenerated between (ago(30d) .. ago(1d)) and SourceIP in (<agent_runtime_ips>) | distinct DestinationHostName;
CommonSecurityLog | where TimeGenerated > ago(1d) and SourceIP in (<agent_runtime_ips>)
| join kind=leftanti known on DestinationHostName
| summarize n=count(), first=min(TimeGenerated) by DestinationHostName
```
**SPL**
```spl
index=proxy src_ip IN (<agent_runtime_ips>) earliest=-30d
| stats min(_time) AS first_seen count BY dest_host
| where first_seen > relative_time(now(), "-1d")
```
**ES|QL**
```esql
FROM logs-proxy*
| WHERE @timestamp > NOW() - 30 days AND source.ip IN (<agent_runtime_ips>)
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY url.domain
| WHERE first_seen > NOW() - 1 day
```
