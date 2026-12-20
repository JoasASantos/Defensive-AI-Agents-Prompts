# Kubernetes audit log cheat sheet

## Where the audit log lives

| Platform | Location | Notes |
|---|---|---|
| EKS | CloudWatch Logs group `/aws/eks/<cluster>/cluster`, stream prefix `kube-apiserver-audit-` | Control-plane logging type `audit` must be enabled; GuardDuty EKS Protection consumes it separately |
| AKS | Diagnostic setting categories `kube-audit` and `kube-audit-admin` (admin excludes get/list) → Log Analytics `AKSAudit`/`AKSAuditAdmin` (resource-specific) or `AzureDiagnostics` (legacy) | `kube-audit-admin` is cheaper but drops reads, so secrets `get`/`list` are lost |
| GKE | Cloud Logging, `resource.type="k8s_cluster"`, `logName` `cloudaudit.googleapis.com%2Factivity` (writes) and `%2Fdata_access` (reads, must be enabled) | Fields under `protoPayload` (`methodName` like `io.k8s.core.v1.pods.exec.create`) |
| Self-managed / OpenShift | `--audit-log-path` / `--audit-webhook-config-file` with an audit `Policy` | Check the policy: many default to `Metadata` or exclude `secrets` bodies (correct) and `events` |

## Event shape (audit.k8s.io/v1 Event)

Key fields: `auditID`, `stage` (`RequestReceived`, `ResponseStarted`, `ResponseComplete`, `Panic`), `level`,
`verb`, `requestURI`, `user.{username,uid,groups,extra}`, `impersonatedUser`, `sourceIPs[]`, `userAgent`,
`objectRef.{resource,subresource,namespace,name,apiGroup,apiVersion}`, `responseStatus.code`,
`requestObject` / `responseObject` (only at `Request`/`RequestResponse` level),
`annotations["authorization.k8s.io/decision"]`, `annotations["authorization.k8s.io/reason"]`,
`annotations["pod-security.kubernetes.io/enforce-policy"]`, `requestReceivedTimestamp`, `stageTimestamp`.

Dedupe by `auditID` and keep `ResponseComplete` (or `ResponseStarted` for long-running `exec`/`watch`).

## High-signal verb/resource pairs

| verb | objectRef.resource / subresource | Why it matters | ATT&CK |
|---|---|---|---|
| `create` | `pods` / `exec`, `attach` | Interactive command in a container (`requestURI` contains `command=` params) | T1609 |
| `create` | `pods` / `portforward`; `get` `services/proxy`, `nodes/proxy` | Tunnel into cluster workloads / kubelet API | T1609 |
| `create` | `pods`, `deployments`, `daemonsets`, `jobs`, `cronjobs` | New workload; inspect `requestObject.spec` for privileged settings | T1610, T1053.007 |
| `create`/`update`/`patch` | `clusterrolebindings`, `rolebindings` | Check `roleRef.name` (`cluster-admin`, `admin`, `edit`) and `subjects` | T1098 |
| `create`/`update`/`patch` | `clusterroles`, `roles` | `rules` with `*` verbs/resources, or `escalate`, `bind`, `impersonate` verbs | T1098 |
| `escalate`, `bind`, `impersonate` | roles / users / groups / serviceaccounts | Explicit privilege-escalation verbs | T1098 |
| `create` | `serviceaccounts` / `token` | TokenRequest for another SA: minting credentials | T1528 |
| `list`/`watch`/`get` | `secrets` (no namespace or `kube-system`) | Credential harvesting | T1552.007 |
| `create` | `secrets` of type `kubernetes.io/service-account-token` | Long-lived SA token for persistence | T1098 |
| `create`/`patch` | `mutatingwebhookconfigurations`, `validatingwebhookconfigurations` | Injecting into every new pod / disabling admission | T1525 (backdoored workloads) |
| `create` | `selfsubjectaccessreviews`, `selfsubjectrulesreviews` (burst) | Permission discovery (`kubectl auth can-i --list`) | T1613 |
| `delete` | `events` | Removing evidence | T1070 |
| `patch`/`update` | `nodes` (labels/taints), `pods` with `nodeName` set to a control-plane node | Scheduling onto sensitive nodes | T1610 |
| `create` | `certificatesigningrequests`; `update` `certificatesigningrequests/approval` | Minting client certificates (long-lived, survive token rotation) | T1098 |
| any | user `system:anonymous`, group `system:unauthenticated` with code 2xx | Anonymous access | T1078.001 |

Privileged pod spec markers to grep in `requestObject.spec`:
`securityContext.privileged: true`, `allowPrivilegeEscalation: true`, `capabilities.add` containing `SYS_ADMIN`,
`SYS_PTRACE`, `NET_ADMIN`, `SYS_MODULE`, `hostPID: true`, `hostIPC: true`, `hostNetwork: true`,
`volumes[].hostPath.path` in (`/`, `/etc`, `/root`, `/var/run/docker.sock`, `/run/containerd/containerd.sock`,
`/var/lib/kubelet`, `/proc`), `runAsUser: 0`, `automountServiceAccountToken: true` for SAs with broad RBAC.

## Known benign identities (verify per cluster)
- `system:kube-controller-manager`, `system:kube-scheduler`, `system:serviceaccount:kube-system:*-controller`.
- GitOps/CI: `system:serviceaccount:argocd:argocd-application-controller`, `flux-system:*`, CI runner SAs.
- Managed control-plane identities: EKS `eks:*` users, AKS `aksService`/`masterclient`, GKE `system:gke-*`.
- System DaemonSets that legitimately run privileged: CNI (aws-node, azure-cni, calico-node, cilium), CSI node
  drivers, kube-proxy, node-exporter, log forwarders, runtime security sensors. Validate by image digest and
  namespace, not by name: attackers reuse these names (T1036.005).

## Read-only triage commands (for the analyst when `k8s.inventory` is unavailable)
```bash
kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | "\(.metadata.name)\t\(.metadata.creationTimestamp)\t\([.subjects[]? | "\(.kind):\(.namespace // "")/\(.name)"] | join(","))"'
kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.containers[]; .securityContext.privileged==true) or .spec.hostPID==true or .spec.hostNetwork==true or any(.spec.volumes[]?; .hostPath!=null)) | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.nodeName)\t\([.spec.containers[].image]|join(","))"'
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{"\t"}{range .status.containerStatuses[*]}{.imageID}{" "}{end}{"\n"}{end}'
kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations -o wide
kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token
kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>
kubectl get events -A --sort-by=.lastTimestamp | tail -200
kubectl get <kind> <name> -n <ns> -o yaml > evidence-<kind>-<name>.yaml   # preserve before any change
```
These are read-only. Do not run `exec`, `debug`, `cp` into suspect pods during investigation.

## Containment manifests (tier C, approval required)

Deny-all NetworkPolicy for a labelled pod (label the pod first: `kubectl label pod <p> -n <ns> ir-quarantine=true`):
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ir-quarantine
  namespace: <ns>
spec:
  podSelector:
    matchLabels:
      ir-quarantine: "true"
  policyTypes: ["Ingress", "Egress"]
```
Labelling a pod that belongs to a ReplicaSet does not remove it from the Service selector; if the attacker is
inside the pod and the app must stay up, scale a clean replacement first.
