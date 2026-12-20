# Cloud resource quarantine: per-provider notes

No provider is required. Map `cloud.snapshot` and `cloud.quarantine_resource` in `capabilities.yaml`.
Command names are commonly documented forms; confirm them against current provider documentation.

| Step | AWS | Azure | GCP | OCI |
|---|---|---|---|---|
| Snapshot | `ec2 create-snapshot` per EBS volume (instance-store is not snapshotable: collect live) | `az snapshot create` per managed disk | `gcloud compute disks snapshot` | Boot/block volume backup |
| Deletion protection | `modify-instance-attribute --disable-api-termination`, also `--disable-api-stop` if needed | Resource lock `CanNotDelete` | `--deletion-protection` | Resource lock (where supported) |
| Group detach | `autoscaling detach-instances --should-decrement-desired-capacity false` (or set instance to Standby) | Remove from VMSS (protect from scale-in) / backend pool | Abandon instance from MIG | Detach from instance pool |
| LB deregister | `elbv2 deregister-targets` | Remove NIC from backend pool | Remove from backend service / instance group | Remove backend |
| Network isolation | Dedicated quarantine SG (no rules) via `modify-instance-attribute --groups` | NSG on the NIC with deny-all at priority 100; or ASG (application security group) quarantine | VPC firewall deny-all ingress/egress, priority 0, target tag `ir-quarantine` (add tag, remove other tags/SAs) | NSG with no rules; remove from other NSGs/security lists |
| Identity detach | `disassociate-iam-instance-profile`; deny `aws:TokenIssueTime` on the role | Remove system/user-assigned managed identity | Change SA to none (`set-service-account --no-service-account --no-scopes`, needs stop on some versions: then only revoke SA's roles instead) | Remove from dynamic group / matching rule |
| Storage lock | S3 Block Public Access + bucket policy deny except IR role | Storage account: disable public access, firewall default deny, rotate keys | Public access prevention, remove `allUsers`/`allAuthenticatedUsers` | Make bucket private, revoke PARs |
| Tagging | `create-tags` | `az tag update` | labels | freeform tags |

## Connection tracking caveats
- AWS security groups are stateful: changing the SG may not cut **tracked** existing connections. AWS
  guidance: tracked flows persist; use a NACL deny on the subnet for the instance IP (stateless, cuts
  immediately) when a live session must end. Untracked flows (rules allowing 0.0.0.0/0 all traffic) do end.
- Azure NSG changes apply to new flows; existing flows may continue for a few minutes.
- GCP firewall rules are stateful; established connections are evaluated on change but confirm in flow logs.

## Common evidence to preserve before or right after quarantine
Console output / serial log, instance metadata (user data), IMDS access logs if available, memory via
provider agent (SSM Run Command, Azure Run Command, OS Config) or EDR, VPC flow logs export, audit-log export.

## Serverless and PaaS
- AWS Lambda: set reserved concurrency to 0 (stops invocations), remove triggers, snapshot code/version.
- Azure Functions / App Service: stop the app or restrict access (IP restrictions deny-all), export content.
- GCP Cloud Run/Functions: ingress internal-only, remove `allUsers` invoker, scale to 0.
