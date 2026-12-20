# Cloud containment playbook

Ordered, approval-gated actions per cloud. Every step lists the capability, tier and rollback. The agent
**proposes**; a human approves tier C and D steps (unless a narrow `preapproved_actions` entry matches) and
the approver's name and time are recorded in `details.containment_plan[].approved_by`.

CLI snippets are reference implementations for the analyst or for the tool that backs the capability. Check
them against current provider documentation before use; do not paste secrets into tickets.

## Order of operations

1. **Preserve** (R / R*): export logs for the window, record current IAM/trust/bucket policies, snapshot
   affected volumes and disks, capture instance metadata. Changes after this point destroy context.
2. **Cut the attacker's access** (C): deactivate keys, revoke active sessions, block the principal with a
   deny policy. Do all credentials in the session chain in the same change window. Partial containment warns
   the attacker and lets them use the persistence they already planted.
3. **Evict persistence** (C → D): remove attacker-created keys, users, trust entries, app credentials, SA
   keys, functions, SSH keys/startup scripts. Disable first (C), delete later (D) once the investigation is closed.
4. **Contain workloads** (C): isolate compromised instances with a quarantine security group / NSG / firewall
   tag; stop (not terminate) mining instances after snapshot.
5. **Recover and harden**: rotate secrets the attacker read (D when org-wide), restore logging, add guardrails
   (SCP, Azure Policy, Org Policy), fix the enabling misconfiguration.

Before each C step, state the **blast radius**: which pipelines, apps or people use this credential/resource
and what breaks. Coordinate with the owner from `asset.lookup` / tags.

## AWS

| # | Action | Capability | Tier | Rollback |
|---|---|---|---|---|
| A1 | Confirm trail coverage and export CloudTrail for the window (CloudTrail Lake query or S3 copy to a forensics account) | `cloud.audit_logs` | R | n/a |
| A2 | Snapshot EBS volumes of affected instances; tag `forensic=true`, `case=<id>`; copy to forensics account | `cloud.snapshot` | R* | Delete snapshot after retention |
| A3 | Deactivate (do not delete) compromised IAM user access keys: `aws iam update-access-key --user-name <u> --access-key-id <AKIA…> --status Inactive` | `cloud.disable_key` | C | `--status Active` |
| A4 | Revoke **active STS sessions** for a role: attach an inline deny on sessions issued before now (what the console's "Revoke active sessions" does) | `cloud.quarantine_resource` | C | Remove the inline policy |
| A5 | Deny-all on the compromised user/role (attach a quarantine policy; AWS also applies `AWSCompromisedKeyQuarantineV2`/`V3` automatically in some leak cases: check whether it is already attached) | `cloud.quarantine_resource` | C | Detach the policy |
| A6 | Disable console access: `aws iam delete-login-profile --user-name <u>` (record that it existed) | `cloud.quarantine_resource` | C | Re-create login profile with a new password |
| A7 | Isolate instance: replace security groups with an empty quarantine SG (no ingress/egress except forensics); detach the instance profile if creds were stolen from IMDS | `cloud.quarantine_resource` | C | Restore recorded SGs / profile |
| A8 | Stop mining instances after A2 | `cloud.quarantine_resource` | C | Start instance |
| A9 | Org guardrail: SCP denying the attacker's actions or regions on the affected account (e.g. deny `ec2:RunInstances` outside approved regions; deny `cloudtrail:StopLogging`/`DeleteTrail`) | `cloud.quarantine_resource` | C (org-wide scope → treat as D) | Detach SCP |
| A10 | Delete attacker-created users, keys, roles, functions, instances, snapshots shared externally (after evidence is preserved) | `cloud.delete_resource` | D | Not reversible |
| A11 | Rotate secrets read by the attacker (Secrets Manager, SSM SecureString, DB passwords, third-party API keys) | — | D if org-wide; else C | Old secret version kept until cut-over |

Session revocation policy (A4). Use the incident time in UTC; it denies every action for sessions issued
before that time, so legitimate workloads must re-assume the role (they get new sessions automatically):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "RevokeOlderSessions",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*",
    "Condition": {"DateLessThan": {"aws:TokenIssueTime": "2026-12-20T14:00:00Z"}}
  }]
}
```

Quarantine policy for a user or role (A5); scope by source IP only if you are sure of the legitimate source:
```json
{
  "Version": "2012-10-17",
  "Statement": [{"Sid": "IRQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}]
}
```

Notes:
- Deactivating an IAM user key does **not** invalidate STS credentials already obtained with it
  (`GetSessionToken`/`GetFederationToken`/`AssumeRole`). Pair A3 with A4/A5 on the user and on every role
  it assumed.
- An explicit deny in an identity policy cannot stop a root user. Root compromise: reset root password, remove
  root keys, re-enroll MFA through the account recovery path; escalate to `incident-response-commander`.
- If `UpdateAssumeRolePolicy` added an external principal, restore the recorded trust policy (C) before
  revoking sessions, otherwise the attacker re-assumes immediately.

## Azure / Entra ID

| # | Action | Capability | Tier | Rollback |
|---|---|---|---|---|
| Z1 | Export Activity Log, Entra audit/sign-in, Key Vault and storage logs for the window | `cloud.audit_logs` | R | n/a |
| Z2 | Snapshot OS/data disks of affected VMs (`az snapshot create --source <disk-id>`), lock the snapshot, keep in a forensics subscription | `cloud.snapshot` | R* | Delete after retention |
| Z3 | Remove attacker role assignments (record them first) | `idp.remove_role` / `cloud.quarantine_resource` | C | Re-create assignment |
| Z4 | Disable compromised user and revoke sessions (`revokeSignInSessions`) | `idp.disable_user`, `idp.revoke_sessions` | C | Enable user |
| Z5 | Remove attacker-added secrets/certificates from app registrations and service principals (record key IDs) | `cloud.disable_key` | C | Cannot restore the same secret: issue a new one to the legitimate owner |
| Z6 | Disable a compromised service principal (`accountEnabled=false`) | `cloud.quarantine_resource` | C | Re-enable |
| Z7 | Rotate storage account keys if `listKeys` was called by the attacker (breaks apps using the key) | `cloud.disable_key` | C (D if many apps) | Not reversible for the old key |
| Z8 | Isolate VM: NSG deny-all with forensics exception; deallocate mining VMs after Z2 | `cloud.quarantine_resource` | C | Restore NSG / start VM |
| Z9 | Restore diagnostic settings and Defender plans; add Azure Policy deny for the abused action | `cloud.quarantine_resource` | C | Remove policy |
| Z10 | Delete attacker resources (VMs, VMSS, apps, automation accounts) | `cloud.delete_resource` | D | Not reversible |

Notes: Entra access tokens remain valid until expiry (typically 60–90 min) unless the resource supports
Continuous Access Evaluation; plan for that gap. Hand Entra user-side work to `identity-compromise-investigation`.

## GCP

| # | Action | Capability | Tier | Rollback |
|---|---|---|---|---|
| G1 | Export Admin Activity and Data Access logs for the window (sink to a locked forensics bucket) | `cloud.audit_logs` | R | n/a |
| G2 | Snapshot persistent disks (`gcloud compute snapshots create … --source-disk`) into a forensics project | `cloud.snapshot` | R* | Delete after retention |
| G3 | Disable compromised SA keys: `gcloud iam service-accounts keys disable <key-id> --iam-account <sa>` | `cloud.disable_key` | C | `keys enable` |
| G4 | Disable the service account (`gcloud iam service-accounts disable <sa>`) if all its usage is suspect | `cloud.quarantine_resource` | C | `enable` (breaks workloads using it: check) |
| G5 | Remove attacker IAM bindings (record the policy etag and JSON first) | `cloud.quarantine_resource` | C | Re-apply recorded policy |
| G6 | IAM deny policy on the principal or project for the abused permissions | `cloud.quarantine_resource` | C | Delete deny policy |
| G7 | Remove attacker `ssh-keys` / `startup-script` metadata; isolate VM with a firewall rule on a quarantine network tag; stop mining VMs after G2 | `cloud.quarantine_resource` | C | Restore metadata / tag |
| G8 | Org Policy constraints: `iam.disableServiceAccountKeyCreation`, `compute.vmExternalIpAccess`, resource locations | `cloud.quarantine_resource` | C (org-wide → D) | Revert constraint |
| G9 | Delete attacker SA keys, SAs, instances, sinks | `cloud.delete_resource` | D | Not reversible |

Note: OAuth access tokens minted from a disabled key or via impersonation stay valid until expiry (default
1 h; up to 12 h when the org policy allows extended lifetime). Track that window.

## Kubernetes workloads in the blast radius
If compromised credentials reached EKS/AKS/GKE clusters (e.g. `eks:DescribeCluster`, `ListClusterUserCredential`,
`container.clusters.getCredentials`), hand off to `kubernetes-security-investigation` for in-cluster containment.

## Approval record template
```
Action: <capability> on <target> | Tier: <C/D> | Blast radius: <who/what breaks>
Rollback: <exact steps> | Evidence preserved: <snapshot IDs / log export path>
Approved by: <name, role> at <UTC time> | Justification: <one line> | Executed by: <agent/analyst> at <UTC time>
```
