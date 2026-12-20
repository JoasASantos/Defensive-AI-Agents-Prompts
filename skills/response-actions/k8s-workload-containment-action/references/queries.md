# Kubernetes containment: verification queries

> **Validate field names** against your schema: Kubernetes audit logs arrive with different shapes per
> platform (EKS CloudWatch, AKS `AKSAudit`/`AzureDiagnostics`, GKE Cloud Audit Logs, self-managed). Replace
> `<NS>`, `<POD>`, `<POD_IP>`, `<T0>` (containment time, UTC).

## 1. Exec/attach/port-forward into the quarantined pod after T0 (should be responders only)

**KQL (AKS resource-specific table)**
```kql
AKSAudit
| where TimeGenerated > datetime(<T0>)
| where ObjectRef has "<POD>" and ObjectRef has "<NS>"
| where Verb in ("create", "get") and tostring(ObjectRef) has_any ("exec", "attach", "portforward")
| project TimeGenerated, User, SourceIps, Verb, ObjectRef, ResponseStatus
```

**SPL**
```spl
index=k8s_audit objectRef.namespace="<NS>" objectRef.name="<POD>" earliest="<T0>"
  objectRef.subresource IN ("exec","attach","portforward")
| table _time, user.username, sourceIPs{}, verb, objectRef.subresource, responseStatus.code
```

**ES|QL**
```esql
FROM logs-kubernetes.audit_logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE kubernetes.audit.objectRef.namespace == "<NS>" AND kubernetes.audit.objectRef.name == "<POD>"
| WHERE kubernetes.audit.objectRef.subresource IN ("exec", "attach", "portforward")
| KEEP @timestamp, kubernetes.audit.user.username, kubernetes.audit.sourceIPs, kubernetes.audit.verb
```

## 2. Changes to containment objects (someone or something reverting them)
Search audit logs for `patch|update|delete` on: the pod's labels, `networkpolicies/quarantine-*`, the node
(`spec.unschedulable`), the Deployment `scale` subresource, and HPA, after T0. A GitOps controller user
(`system:serviceaccount:argocd:*`, `flux-system`) appearing here means sync was not paused.

**KQL**
```kql
AKSAudit
| where TimeGenerated > datetime(<T0>)
| where Verb in ("patch", "update", "delete")
| where ObjectRef has_any ("quarantine-", "<POD>") or (ObjectRef has "nodes" and RequestObject has "unschedulable")
| project TimeGenerated, User, Verb, ObjectRef
```

**SPL**
```spl
index=k8s_audit verb IN ("patch","update","delete") earliest="<T0>"
  (objectRef.name="quarantine-*" OR objectRef.name="<POD>" OR objectRef.resource="nodes")
| table _time, user.username, verb, objectRef.resource, objectRef.name
```

**ES|QL**
```esql
FROM logs-kubernetes.audit_logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE kubernetes.audit.verb IN ("patch", "update", "delete")
| WHERE kubernetes.audit.objectRef.name LIKE "quarantine-*" OR kubernetes.audit.objectRef.name == "<POD>" OR kubernetes.audit.objectRef.resource == "nodes"
| KEEP @timestamp, kubernetes.audit.user.username, kubernetes.audit.verb, kubernetes.audit.objectRef.resource, kubernetes.audit.objectRef.name
```

## 3. Flows from the pod IP after T0 (expect none)
Use CNI flow logs (Cilium Hubble, Calico flow logs), VPC flow logs (pod IPs are VPC IPs on EKS VPC-CNI and
Azure CNI), or NDR.

**KQL (VNet flow logs / traffic analytics)**
```kql
NTANetAnalytics
| where TimeGenerated > datetime(<T0>)
| where SrcIp == "<POD_IP>"
| summarize Flows=count() by DestIp, DestPort, FlowStatus
```

**SPL**
```spl
index=network (src_ip="<POD_IP>" OR src="<POD_IP>") earliest="<T0>"
| stats count by dest_ip, dest_port, action
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>") AND source.ip == "<POD_IP>"
| STATS flows = COUNT(*) BY destination.ip, destination.port, event.outcome
```
Pod IPs are reused quickly: restrict the time window and confirm the IP still belongs to the quarantined pod.
