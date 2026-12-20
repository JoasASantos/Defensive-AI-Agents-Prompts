# Kubernetes containment: commands, manifests and platform notes

No vendor is required. These are standard Kubernetes operations; run them through a mapped tool, a GitOps
PR, or an operator. Confirm flags against your `kubectl` and cluster versions. Placeholders: `<NS>`, `<POD>`,
`<NODE>`, `<RID>` (request_id, lower-case, DNS-safe).

## 1. Pre-state capture (read-only)
```bash
kubectl -n <NS> get pod <POD> -o yaml > pod.yaml
kubectl -n <NS> get pod <POD> -o jsonpath='{.metadata.ownerReferences}'
kubectl -n <NS> get svc,endpointslices -o wide | grep -i <POD-IP-or-labels>
kubectl -n <NS> get networkpolicy,pdb,hpa -o yaml > ns-policies.yaml
kubectl -n <NS> logs <POD> --all-containers --timestamps > logs.txt
kubectl -n <NS> logs <POD> --all-containers --previous --timestamps > logs-prev.txt 2>/dev/null
kubectl get node <NODE> -o yaml > node.yaml
```
Node-level (via node debug or SSM/IAP, not inside the container): `crictl ps`, `crictl inspect <id>`,
`crictl logs <id>`.

## 2. Orphan and label the pod
Remove only the labels used by the controller and Service selectors (read them from the ReplicaSet and Service):
```bash
kubectl -n <NS> label pod <POD> security.incident/quarantine=<RID> --overwrite
kubectl -n <NS> label pod <POD> app- pod-template-hash-      # example selector labels; use the real ones
```
The ReplicaSet creates a replacement; the orphaned pod keeps running.

## 3. Deny-all NetworkPolicy for quarantined pods
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: quarantine-<RID>
  namespace: <NS>
  annotations:
    security.incident/request-id: "<RID>"
    security.incident/incident-ref: "<INCIDENT>"
spec:
  podSelector:
    matchLabels:
      security.incident/quarantine: "<RID>"
  policyTypes: ["Ingress", "Egress"]
  ingress: []
  egress: []
```
NetworkPolicies are additive (allow-lists): an existing policy that allows traffic to pods matching *other*
labels does not apply once the labels are removed, but a namespace-wide allow policy (empty podSelector)
still matches. Check and, if needed, use CNI-specific deny policies (Cilium `CiliumNetworkPolicy` with
`ingressDeny/egressDeny`, Calico `GlobalNetworkPolicy` with `action: Deny` and higher precedence).

## 4. Node
```bash
kubectl cordon <NODE>
kubectl taint nodes <NODE> security.incident/quarantine=true:NoSchedule
# NOT: kubectl drain <NODE>  (evicts the quarantined pod)
```

## 5. Scale to zero / service account
```bash
kubectl -n <NS> get hpa                       # set minReplicas 0 or remove HPA first (record pre-state)
kubectl -n <NS> scale deployment/<NAME> --replicas=0
kubectl -n <NS> get secrets --field-selector type=kubernetes.io/service-account-token
kubectl -n <NS> get rolebindings,clusterrolebindings -o wide | grep <SA>
```
Projected (bound) tokens expire (default 1 h, audience-bound) but are valid until then; deleting and recreating
the ServiceAccount invalidates tokens bound to the old SA UID.

## 6. Rollback
```bash
kubectl uncordon <NODE>; kubectl taint nodes <NODE> security.incident/quarantine-
kubectl -n <NS> scale deployment/<NAME> --replicas=<pre_state.replicas>
kubectl -n <NS> delete networkpolicy quarantine-<RID>    # only after the quarantined pod is gone
```

## Platform notes
| Platform | Notes |
|---|---|
| Amazon EKS | Node VM isolation via EC2 security group swap (`cloud-resource-quarantine-action`); pods with security groups for pods need SG change too; IRSA/Pod Identity credentials: revoke the IAM role sessions |
| Azure AKS | NetworkPolicy needs Azure NPM, Calico or Cilium; node = VMSS instance (NSG on NIC/subnet); workload identity = managed identity / federated credential |
| Google GKE | Dataplane V2 (Cilium) enforces policy; Autopilot restricts node actions (cordon/taints limited); Workload Identity → disable the GSA key / remove binding |
| OpenShift | `oc` equivalents; `EgressFirewall` and `AdminNetworkPolicy` (higher precedence) available |
| Rancher / k3s | Check whether the bundled CNI (Flannel) enforces policy; k3s embeds a policy controller |

Runtime tools that may expose containment actions through their APIs: Defender for Containers, Sysdig Secure
(kill/pause/stop container), Prisma Cloud Compute (prevent/block), Aqua (runtime policies), Wiz Runtime
Sensor, CrowdStrike Falcon Cloud Security, SentinelOne Cloud Workload Security, NeuVector (quarantine).
Pausing a container keeps memory (good for forensics) and is preferable to stop/kill when available.
