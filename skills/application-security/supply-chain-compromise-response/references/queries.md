# Supply-chain compromise query pack

Table and field names are **examples** (Defender XDR, Sentinel GitHub connector, Splunk, Elastic ECS).
**Validate every field name and index against your local schema before running.** Replace `<…>`.
Window: malicious publish time − 1 h → now.

## 1. Package manager / runtime spawning suspicious children (endpoints, self-hosted runners)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > datetime(<window_start>)
| where InitiatingProcessFileName in~ ("node","node.exe","npm","npm.cmd","python","python3","python.exe","pip","pip3","ruby","dotnet.exe")
| where FileName in~ ("sh","bash","cmd.exe","powershell.exe","pwsh","curl","wget","curl.exe","certutil.exe","nc")
   or ProcessCommandLine has_any ("<ioc-domain>", "base64", ".npmrc", ".aws/credentials", "/proc/", "IMDS", "169.254.169.254")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
```

**SPL (Sysmon / EDR CIM)**
```spl
index=edr earliest="<window_start>" parent_process_name IN (node,node.exe,npm,python,python3,pip,pip3,ruby)
  (process_name IN (sh,bash,cmd.exe,powershell.exe,curl,wget,certutil.exe) OR process="*<ioc-domain>*" OR process="*.npmrc*")
| table _time dest user parent_process process
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp >= "<window_start>" AND process.parent.name IN ("node","npm","python","python3","pip","pip3","ruby")
  AND (process.name IN ("sh","bash","curl","wget","powershell.exe","cmd.exe") OR process.command_line LIKE "*<ioc-domain>*")
| KEEP @timestamp, host.name, user.name, process.parent.command_line, process.command_line
```

## 2. Egress to payload infrastructure from runners and laptops

**KQL**
```kql
DeviceNetworkEvents
| where Timestamp > datetime(<window_start>) and RemoteUrl has_any (<ioc-domain-list>)
| summarize first=min(Timestamp), n=count() by DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP
```

**SPL**
```spl
index=dns OR index=proxy earliest="<window_start>" (query IN (<ioc-domains>) OR url IN (<ioc-domains>))
| stats min(_time) as first count by src host query url
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= "<window_start>" AND (dns.question.name IN (<ioc-domains>) OR destination.domain IN (<ioc-domains>))
| STATS first = MIN(@timestamp), n = COUNT(*) BY host.name, source.ip, process.name
```

## 3. GitHub audit: workflow runs, new secrets/keys, publishes in the window

**KQL (GitHub audit to Sentinel; table name depends on connector)**
```kql
GitHubAuditLogPolling_CL
| where TimeGenerated > datetime(<window_start>)
| where action_s in ("workflows.completed_workflow_run","repo.add_deploy_key","public_key.create","hook.create",
    "org.add_member","protected_branch.destroy","packages.package_version_published","personal_access_token.request_created",
    "repository_secret_scanning.disable","workflows.disable_workflow")
| project TimeGenerated, action_s, actor_s, repo_s, actor_ip_s
```

**SPL**
```spl
index=github sourcetype="github:enterprise:audit" earliest="<window_start>"
  action IN ("workflows.completed_workflow_run","repo.add_deploy_key","hook.create","packages.package_version_published","protected_branch.destroy","org.add_member")
| table _time action actor repo actor_ip
```

**ES|QL**
```esql
FROM logs-github.audit-*
| WHERE @timestamp >= "<window_start>" AND event.action IN ("workflows.completed_workflow_run","repo.add_deploy_key",
  "hook.create","packages.package_version_published","protected_branch.destroy","org.add_member")
| KEEP @timestamp, event.action, user.name, github.repo, source.ip
```

## 4. CI-role / OIDC-federated cloud role use after the window started (AWS example)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > datetime(<window_start>)
| where UserIdentityArn has "<ci-role-name>" or (EventName == "AssumeRoleWithWebIdentity" and RequestParameters has "<ci-role-name>")
| summarize n=count(), actions=make_set(EventName, 100) by SourceIpAddress, UserAgent
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail earliest="<window_start>" ("userIdentity.arn"="*<ci-role-name>*" OR (eventName=AssumeRoleWithWebIdentity "<ci-role-name>"))
| stats count values(eventName) as actions by sourceIPAddress userAgent
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp >= "<window_start>" AND aws.cloudtrail.user_identity.arn LIKE "*<ci-role-name>*"
| STATS n = COUNT(*), actions = VALUES(event.action) BY source.ip, user_agent.original
```
Expected source IPs for hosted CI are the provider's published ranges; anything else using the CI role is
a strong misuse signal.
