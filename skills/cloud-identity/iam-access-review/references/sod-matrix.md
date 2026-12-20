# Privileged-role catalog and separation-of-duties matrix

Starting point only. **Replace with your organization's approved catalog and SoD policy**; audit and
compliance own the final matrix. Role names are vendor examples and change over time.

## 1. Privileged-role catalog (tiering)

Tier 0 = can take over the identity plane or the whole organization. Tier 1 = full control of a workload,
subscription, account or project. Tier 2 = scoped administrative rights.

### Microsoft Entra ID / Microsoft 365
| Role | Tier | Notes |
|---|---|---|
| Global Administrator | 0 | Keep 2–4 holders, dedicated cloud-only accounts, phishing-resistant MFA |
| Privileged Role Administrator | 0 | Can grant any role |
| Privileged Authentication Administrator | 0 | Can reset MFA/passwords of admins |
| Hybrid Identity Administrator | 0 | Federation and sync configuration |
| Partner Tier2 Support | 0 | Legacy, should be empty |
| Application Administrator / Cloud Application Administrator | 0–1 | Can add credentials to privileged service principals |
| Security Administrator | 1 | Conditional access, security policies |
| Conditional Access Administrator | 1 | Can weaken sign-in controls |
| Exchange Administrator / SharePoint Administrator | 1 | Mailbox/file access at scale |
| Intune Administrator | 1 | Code execution on managed devices |
| User Administrator / Authentication Administrator / Helpdesk Administrator | 2 | Password/MFA resets for non-admins |
| Global Reader / Security Reader | 2 | Read-only but broad visibility |
| Azure RBAC: Owner, User Access Administrator at management group/root | 0 | Equivalent to tier 0 for Azure |
| Azure RBAC: Owner/Contributor at subscription | 1 | |

### Active Directory
| Group/right | Tier |
|---|---|
| Enterprise Admins, Domain Admins, Schema Admins, Administrators (domain) | 0 |
| Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners | 0 (practical paths to DC compromise) |
| Accounts with DCSync rights (Replicating Directory Changes / All) | 0 |
| Accounts with GenericAll/WriteDacl on tier-0 objects, admins of AD-connected sync and PKI servers | 0 |
| Local admin on servers (via GPO/LAPS readers) | 1 |

### AWS
| Permission | Tier |
|---|---|
| Root user of the management account; any root with active keys | 0 |
| `AdministratorAccess` or `*:*` in the management account; IAM Identity Center admin | 0 |
| `iam:*`, `organizations:*`, `sts:AssumeRole` into admin roles across accounts | 0 |
| `AdministratorAccess` in a member account | 1 |
| `iam:PassRole` + compute create (`ec2:RunInstances`, `lambda:CreateFunction`) | 1 (privilege escalation path) |
| `iam:CreateAccessKey`, `iam:AttachUserPolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy` on others | 1 (escalation path) |
| `PowerUserAccess` | 1–2 |

### GCP
| Role | Tier |
|---|---|
| `roles/resourcemanager.organizationAdmin`, `roles/iam.organizationRoleAdmin`, `roles/billing.admin` (org) | 0 |
| `roles/owner` at org/folder | 0 |
| `roles/iam.securityAdmin`, `roles/iam.serviceAccountTokenCreator` / `roles/iam.serviceAccountKeyAdmin` on privileged SAs | 0–1 |
| `roles/owner`, `roles/editor` at project | 1 |
| `roles/iam.serviceAccountUser` (actAs) on privileged service accounts | 1 |

### Okta / Google Workspace / SaaS
| Role | Tier |
|---|---|
| Okta Super Administrator, Org Administrator | 0 |
| Okta Application Administrator, Group Administrator (broad scope), API token owners | 1 |
| Google Workspace Super Admin | 0 |
| Google Workspace User Management Admin, Services Admin | 1 |
| GitHub/GitLab org owner, CI/CD admin, secrets manager admin | 0–1 (supply chain) |
| SIEM/EDR admin (can disable sensors, delete logs, create exclusions) | 1 |

## 2. Example SoD conflict rules

Evaluate per human (aggregate across all their accounts: primary, admin, and any shared/service credentials they use).

| ID | Function A | Function B | Risk | Typical mitigation |
|---|---|---|---|---|
| SOD-01 | Create/modify vendor master data | Approve or release payments | Payment fraud | Split roles; dual approval |
| SOD-02 | Create purchase orders | Receive goods / approve invoices | Procurement fraud | Split; 3-way match |
| SOD-03 | Write/merge code to protected branch | Approve the same PR or deploy to production | Unreviewed production change | Branch protection, required reviewer ≠ author |
| SOD-04 | Administer CI/CD pipelines | Administer production secrets/KMS | Secret exfiltration via pipeline | Separate admins; audited break-glass |
| SOD-05 | IAM administrator (grant roles) | Access reviewer / certifier of the same scope | Self-approval of access | Independent reviewer |
| SOD-06 | Security tool admin (SIEM/EDR) | Production/domain admin | Attacker or insider disables detection of own actions | Separate accounts and people; immutable log copy |
| SOD-07 | Log/audit administration (delete, retention) | Activity being logged (e.g. DB admin) | Evidence tampering | Write-once log storage, separate owner |
| SOD-08 | Backup administrator | Production storage delete rights | Ransomware blast radius | Immutable backups, separate identity plane |
| SOD-09 | HR: change employee bank details | Payroll run/approval | Payroll diversion | Dual control |
| SOD-10 | Request privileged access | Approve the same request (PIM/PAM approver) | Self-elevation | Approver ≠ requester enforced in tool |
| SOD-11 | Cloud org/billing admin | Workload owner of production accounts | Unchecked org-level changes | Central platform team ownership |
| SOD-12 | Create user accounts | Assign privileged roles | Ghost admin creation | Split; alert on new-account-to-admin within 24 h |

## 3. Account-type rules
| Account type | Expected | Violation |
|---|---|---|
| Daily-driver (mail, browsing) | No tier-0/1 roles | Any tier-0/1 role → high |
| Dedicated admin (`adm-`) | No mailbox/license, phishing-resistant MFA, PAW/admin hosts only | Mailbox, SMS MFA, sign-ins from regular workstations |
| Break-glass | ≥ 2, cloud-only, excluded from CA only as documented, FIDO2/long password vaulted, sign-in alerting, tested quarterly | Unrecorded sign-in, no alerting, single account |
| Service / workload | Non-interactive only, owner assigned, least privilege, keys rotated or keyless (workload identity federation, managed identity) | Interactive sign-in, no owner, long-lived keys |
| Shared | Avoid; if unavoidable vaulted with check-out | Any privileged shared account without PAM → high |
| Guest | No privileged roles, sponsor assigned, expiry | Privileged role → high/critical |
