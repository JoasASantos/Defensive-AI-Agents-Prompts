# Kubernetes investigation query pack

Same logic in several dialects. Table, index and field names are **examples**: Sentinel/Log Analytics
`AKSAudit` (resource-specific) or `AzureDiagnostics | where Category == "kube-audit"` (legacy, JSON in
`log_s`), Splunk with audit logs in JSON (`sourcetype=kube:apiserver:audit` or as forwarded), Elastic
Kubernetes integration (`logs-kubernetes.audit_logs-*`, fields under `kubernetes.audit.*`), CloudWatch Logs
Insights for EKS, Cloud Logging for GKE. **Validate every table, index and field name against your local
schema before running.** Replace `<…>` placeholders.

## 1. Exec / attach / port-forward into pods

**KQL (AKSAudit)**
```kql
AKSAudit
| where TimeGenerated > ago(7d)
| where ObjectRef.subresource in ("exec","attach","portforward") and Verb == "create"
| project TimeGenerated, User = tostring(User.username), Groups = User.groups, SourceIps,
          Namespace = tostring(ObjectRef.namespace), Pod = tostring(ObjectRef.name),
          Sub = tostring(ObjectRef.subresource), RequestUri, Code = tostring(ResponseStatus.code), UserAgent
| order by TimeGenerated asc
```

**KQL (legacy AzureDiagnostics)**
```kql
AzureDiagnostics
| where Category == "kube-audit" and TimeGenerated > ago(7d)
| extend e = parse_json(log_s)
| where e.objectRef.subresource in ("exec","attach","portforward") and e.verb == "create"
| project TimeGenerated, user = tostring(e.user.username), ns = tostring(e.objectRef.namespace),
          pod = tostring(e.objectRef.name), uri = tostring(e.requestURI), src = tostring(e.sourceIPs[0])
```

**SPL**
```spl
index=<k8s_audit_index> verb=create objectRef.subresource IN ("exec","attach","portforward") earliest=-7d
| table _time user.username user.groups{} sourceIPs{} objectRef.namespace objectRef.name objectRef.subresource requestURI responseStatus.code userAgent
| sort _time
```

**ES|QL**
```esql
FROM logs-kubernetes.audit_logs-*
| WHERE @timestamp > NOW() - 7 days AND kubernetes.audit.verb == "create"
  AND kubernetes.audit.objectRef.subresource IN ("exec","attach","portforward")
| KEEP @timestamp, kubernetes.audit.user.username, kubernetes.audit.sourceIPs,
       kubernetes.audit.objectRef.namespace, kubernetes.audit.objectRef.name, kubernetes.audit.requestURI
| SORT @timestamp ASC
```

**CloudWatch Logs Insights (EKS, log group `/aws/eks/<cluster>/cluster`)**
```
fields @timestamp, user.username, sourceIPs.0, objectRef.namespace, objectRef.name, objectRef.subresource, requestURI
| filter @logStream like /kube-apiserver-audit/
| filter verb = "create" and objectRef.subresource in ["exec","attach","portforward"]
| sort @timestamp asc
```

**GKE Cloud Logging**
```
resource.type="k8s_cluster"
protoPayload.methodName=("io.k8s.core.v1.pods.exec.create" OR "io.k8s.core.v1.pods.attach.create" OR "io.k8s.core.v1.pods.portforward.create")
```

## 2. RBAC changes binding powerful roles

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(30d)
| where ObjectRef.resource in ("clusterrolebindings","rolebindings","clusterroles","roles")
    and Verb in ("create","update","patch")
| extend roleRef = tostring(RequestObject.roleRef.name), subjects = RequestObject.subjects,
         rules = RequestObject.rules
| where roleRef in ("cluster-admin","admin","edit") or tostring(rules) has "\"*\""
     or tostring(rules) has_any ("escalate","bind","impersonate")
| project TimeGenerated, User = tostring(User.username), SourceIps, Verb, Kind = tostring(ObjectRef.resource),
          Name = tostring(ObjectRef.name), roleRef, subjects, Code = tostring(ResponseStatus.code)
```

**SPL**
```spl
index=<k8s_audit_index> objectRef.resource IN ("clusterrolebindings","rolebindings","clusterroles","roles")
  verb IN ("create","update","patch") earliest=-30d
| spath path=requestObject.roleRef.name output=roleRef
| spath path=requestObject.subjects{}.name output=subject
| where roleRef IN ("cluster-admin","admin","edit") OR like(_raw, "%\"verbs\":[\"*\"]%")
| table _time user.username sourceIPs{} verb objectRef.resource objectRef.name roleRef subject responseStatus.code
```

**ES|QL**
```esql
FROM logs-kubernetes.audit_logs-*
| WHERE @timestamp > NOW() - 30 days
  AND kubernetes.audit.objectRef.resource IN ("clusterrolebindings","rolebindings","clusterroles","roles")
  AND kubernetes.audit.verb IN ("create","update","patch")
| KEEP @timestamp, kubernetes.audit.user.username, kubernetes.audit.verb, kubernetes.audit.objectRef.resource,
       kubernetes.audit.objectRef.name, kubernetes.audit.requestObject.roleRef.name
```
(`requestObject` is only indexed at `Request`/`RequestResponse` audit level and if the integration maps it.)

**CloudWatch Logs Insights**
```
fields @timestamp, user.username, verb, objectRef.resource, objectRef.name, requestObject.roleRef.name
| filter objectRef.resource like /rolebindings|roles/ and verb in ["create","update","patch"]
| sort @timestamp asc
```

## 3. Privileged / host-namespace / hostPath pod creation

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(7d) and Verb == "create"
    and ObjectRef.resource in ("pods","deployments","daemonsets","statefulsets","jobs","cronjobs","replicasets")
| extend spec = tostring(RequestObject)
| where spec has "\"privileged\":true" or spec has "\"hostPID\":true" or spec has "\"hostNetwork\":true"
     or spec has "\"hostIPC\":true" or spec has "hostPath" or spec has "SYS_ADMIN" or spec has "docker.sock"
     or spec has "containerd.sock"
| project TimeGenerated, User = tostring(User.username), Namespace = tostring(ObjectRef.namespace),
          Kind = tostring(ObjectRef.resource), Name = tostring(ObjectRef.name), Code = tostring(ResponseStatus.code)
| where User !startswith "system:serviceaccount:kube-system:"   // tune: known controllers
```

**SPL**
```spl
index=<k8s_audit_index> verb=create objectRef.resource IN ("pods","deployments","daemonsets","jobs","cronjobs") earliest=-7d
  ("\"privileged\":true" OR "\"hostPID\":true" OR "\"hostNetwork\":true" OR "hostPath" OR "SYS_ADMIN" OR "docker.sock")
| table _time user.username objectRef.namespace objectRef.resource objectRef.name responseStatus.code
```

**CloudWatch Logs Insights**
```
fields @timestamp, user.username, objectRef.namespace, objectRef.name, objectRef.resource
| filter verb = "create" and objectRef.resource = "pods"
| filter @message like /"privileged":true|"hostPID":true|"hostNetwork":true|hostPath|SYS_ADMIN|docker.sock/
```

## 4. Secrets enumeration and token minting

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(7d)
| where (ObjectRef.resource == "secrets" and Verb in ("list","watch","get"))
     or (ObjectRef.resource == "serviceaccounts" and ObjectRef.subresource == "token" and Verb == "create")
| summarize n=count(), namespaces=dcount(tostring(ObjectRef.namespace)), names=make_set(tostring(ObjectRef.name), 20),
            ips=make_set(tostring(SourceIps[0]), 10)
    by User = tostring(User.username), Verb, Res = strcat(ObjectRef.resource, "/", ObjectRef.subresource), bin(TimeGenerated, 1h)
| where namespaces > 2 or isempty(names[0]) or Res startswith "serviceaccounts"   // empty name = list across ns
```

**SPL**
```spl
index=<k8s_audit_index> ((objectRef.resource=secrets verb IN ("list","watch","get")) OR (objectRef.resource=serviceaccounts objectRef.subresource=token verb=create)) earliest=-7d
| bin _time span=1h
| stats count dc(objectRef.namespace) AS ns values(sourceIPs{}) AS ips BY _time user.username verb objectRef.resource
| where ns>2 OR verb="list"
```

**ES|QL**
```esql
FROM logs-kubernetes.audit_logs-*
| WHERE @timestamp > NOW() - 7 days AND kubernetes.audit.objectRef.resource == "secrets"
  AND kubernetes.audit.verb IN ("list","watch","get")
| STATS n = COUNT(*), ns = COUNT_DISTINCT(kubernetes.audit.objectRef.namespace) BY kubernetes.audit.user.username
| WHERE ns > 2 OR n > 50
| SORT n DESC
```

## 5. Service account token used from outside its pod

Join SA requests with pod IPs. If inventory history is not in the SIEM, export current pod IPs with
`kubectl get pods -A -o wide` and compare manually (pod IPs churn; use the window around the event).

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(7d) and tostring(User.username) startswith "system:serviceaccount:"
| extend src = tostring(SourceIps[0])
| where not(ipv4_is_in_range(src, "<pod CIDR>")) and not(ipv4_is_in_range(src, "<node CIDR>"))
| summarize n=count(), verbs=make_set(Verb), res=make_set(tostring(ObjectRef.resource)), first=min(TimeGenerated)
    by User = tostring(User.username), src, UserAgent
```

**CloudWatch Logs Insights**
```
fields @timestamp, user.username, sourceIPs.0, userAgent, verb, objectRef.resource
| filter user.username like /^system:serviceaccount:/
| filter not isIpv4InSubnet(sourceIPs.0, "<pod CIDR>") and not isIpv4InSubnet(sourceIPs.0, "<VPC CIDR>")
| stats count(*) by user.username, sourceIPs.0, userAgent
```

## 6. Anonymous access that succeeded

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(30d)
| where tostring(User.username) == "system:anonymous" or tostring(User.groups) has "system:unauthenticated"
| where toint(ResponseStatus.code) between (200 .. 299)
| where RequestUri !in ("/healthz","/livez","/readyz","/version") and RequestUri !startswith "/.well-known/openid-configuration"
| summarize n=count(), uris=make_set(RequestUri, 30) by src = tostring(SourceIps[0])
```

**SPL**
```spl
index=<k8s_audit_index> (user.username="system:anonymous" OR user.groups{}="system:unauthenticated") responseStatus.code>=200 responseStatus.code<300
  NOT requestURI IN ("/healthz","/livez","/readyz","/version")
| stats count values(requestURI) AS uris BY sourceIPs{}
```

**GKE Cloud Logging**
```
resource.type="k8s_cluster"
protoPayload.authenticationInfo.principalEmail="system:anonymous"
protoPayload.status.code=0
```

## 7. Persistence: webhooks, DaemonSets/CronJobs in kube-system, CSRs

**KQL**
```kql
AKSAudit
| where TimeGenerated > ago(30d) and Verb in ("create","update","patch")
| where ObjectRef.resource in ("mutatingwebhookconfigurations","validatingwebhookconfigurations","certificatesigningrequests")
     or (ObjectRef.namespace == "kube-system" and ObjectRef.resource in ("daemonsets","cronjobs","deployments"))
| where not(tostring(User.username) has_any ("system:kube-controller-manager","aksService","masterclient"))
| project TimeGenerated, User = tostring(User.username), Verb, Res = tostring(ObjectRef.resource),
          Ns = tostring(ObjectRef.namespace), Name = tostring(ObjectRef.name)
```

## 8. Runtime: miners and escape indicators (EDR / runtime sensor telemetry)

**KQL (Defender for Endpoint on nodes, or Defender for Containers alerts)**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("xmrig","nsenter","crictl","ctr","docker") or ProcessCommandLine has_any
    ("stratum+tcp","--donate-level","nsenter -t 1","chroot /host","release_agent","core_pattern","/var/run/docker.sock")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

**SPL (Falco events forwarded as JSON)**
```spl
index=<falco_index> earliest=-7d (rule IN ("Terminal shell in container","Launch Privileged Container",
  "Detect outbound connections to common miner pool ports","Write below etc","Read sensitive file untrusted")
  OR output="*nsenter*" OR output="*xmrig*")
| stats count values(rule) AS rules BY output_fields.k8s.ns.name output_fields.k8s.pod.name output_fields.container.image.repository
```
(Falco rule names change between ruleset versions; list your deployed rules first.)

**ES|QL (Elastic Defend / Auditbeat on nodes)**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days
  AND (process.name IN ("xmrig","nsenter","crictl","ctr") OR process.command_line LIKE "*stratum+tcp*"
       OR process.command_line LIKE "*release_agent*" OR process.command_line LIKE "*nsenter -t 1*")
| KEEP @timestamp, host.name, container.id, process.name, process.command_line, process.parent.name
```

## 9. Sigma

```yaml
title: Kubernetes ClusterRoleBinding To cluster-admin Created
id: 8f6a2be1-aac9-464b-a4dd-330a9bb06052
status: experimental
description: Detects creation or modification of a (Cluster)RoleBinding referencing cluster-admin.
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    objectRef.resource:
      - clusterrolebindings
      - rolebindings
    verb:
      - create
      - update
      - patch
    requestObject.roleRef.name: cluster-admin
  condition: selection
falsepositives:
  - Cluster bootstrap and platform team changes via GitOps (filter on the GitOps SA and change records)
level: high
tags:
  - attack.privilege-escalation
  - attack.t1098
```

```yaml
title: Kubernetes Exec Into Pod
id: f4059f29-fb68-4211-8fbf-8feb72ea5df2
status: experimental
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    verb: create
    objectRef.resource: pods
    objectRef.subresource:
      - exec
      - attach
  filter_system:
    user.username|startswith: 'system:serviceaccount:kube-system:'
  condition: selection and not filter_system
falsepositives:
  - SRE troubleshooting; prefer correlating with on-call schedule and break-glass approvals
level: medium
tags:
  - attack.execution
  - attack.t1609
```

```yaml
title: Kubernetes Privileged Or Host Namespace Pod Created
id: bd2cdea8-6b0f-4448-a6e0-c1d0b8f2dca7
status: experimental
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    verb: create
    objectRef.resource: pods
  privileged:
    - requestObject.spec.containers.securityContext.privileged: 'true'
    - requestObject.spec.hostPID: 'true'
    - requestObject.spec.hostNetwork: 'true'
    - requestObject.spec.hostIPC: 'true'
  condition: selection and privileged
falsepositives:
  - CNI, CSI, kube-proxy, monitoring and security agents (allow-list by namespace + image digest)
level: medium
tags:
  - attack.privilege-escalation
  - attack.t1611
  - attack.t1610
```
(Nested array fields such as `containers[].securityContext` are matched differently per backend; verify the
converted query.)

## 10. Falco-style runtime rule notes

Runtime detections to have in place (names follow the upstream Falco ruleset style; adapt to your sensor):
- **Terminal shell in container**: `spawned_process and container and shell_procs and proc.tty != 0`.
  Tune by allow-listing debug images, not namespaces.
- **Launch privileged / sensitive-mount container**: `container_started and (container.privileged=true or
  container.mount.dest in (/proc, /var/run/docker.sock, /run/containerd/containerd.sock, /))`.
- **Read SA token by unexpected process**: `open_read and fd.name startswith /var/run/secrets/kubernetes.io/serviceaccount
  and not proc.name in (<app binaries>)`.
- **Contact K8s API server from container**: `outbound and fd.sip = <apiserver IP> and not k8s.ns.name in (<operators>)`.
- **Contact cloud metadata from container**: `outbound and fd.sip = 169.254.169.254 and container`
  (expected for some agents; unexpected for app pods when workload identity is used).
- **Outbound to miner pool ports**: `outbound and fd.sport in (3333, 4444, 5555, 7777, 14444, 45700)`.
- **Escape primitives**: `spawned_process and proc.name = nsenter`, writes to `/proc/sys/kernel/core_pattern`,
  `/sys/fs/cgroup/*/release_agent`, `/proc/sys/fs/binfmt_misc/register`, `init_module`/`finit_module` syscalls.
- **Drift**: execution of a binary not present in the image (`container.image` layer) such as a downloaded miner;
  many sensors expose this as "drift detected" / "new executable in container".
