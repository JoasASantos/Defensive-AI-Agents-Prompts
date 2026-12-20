# Privilege removal: per-vendor notes

No vendor is required. Map `idp.remove_role` in `capabilities.yaml`. Names below are common console/API names;
confirm against your version's documentation.

| Product | Remove action | Eligible / JIT | Verify | Notes |
|---|---|---|---|---|
| Microsoft Entra ID | Remove role assignment (Graph `DELETE /roleManagement/directory/roleAssignments/{id}`) | PIM: remove eligible assignment (`roleEligibilityScheduleRequests` action `adminRemove`) and active (`roleAssignmentScheduleRequests` `adminRemove`) | `idp.list_privileged`; AuditLogs "Remove member from role" | Role-assignable groups: remove the user from the group; administrative-unit scoped roles are separate assignments; also check app-only permissions (e.g., `RoleManagement.ReadWrite.Directory`) and ownership of privileged service principals |
| Azure RBAC | Remove role assignment at scope (`az role assignment delete`) | PIM for Azure resources (eligible/active) | Activity log `Microsoft.Authorization/roleAssignments/delete` | Inherited from management group/subscription: remove at the scope where it is assigned |
| Active Directory | `Remove-ADGroupMember` on privileged groups | n/a (or PAM/time-based membership with TTL in PAM-enabled forests) | Events 4729/4733/4757 (member removed); recursive membership query | Protected groups (AdminSDHolder): removed users keep `adminCount=1` and broken inheritance; reset ACL inheritance after the incident. Kerberos tickets carry old group SIDs until renewal (≤ 10 h): pair with session/TGT purge |
| Okta | Unassign admin role (`DELETE /users/{id}/roles/{roleAssignmentId}`) or remove from admin group | Okta Privileged Access / access requests | System log `user.account.privilege.revoke` | Group-based admin roles: remove group membership |
| Ping | Remove administrator role assignment | | Audit events | |
| Google Workspace / Cloud Identity | Unassign admin role (Directory API `roleAssignments.delete`) | | Admin audit log `UNASSIGN_ROLE` | Super Admin count must stay ≥ 2 |
| GCP IAM | Remove IAM binding (`gcloud projects remove-iam-policy-binding`) | PAM (Privileged Access Manager) grants: revoke grant | `SetIamPolicy` audit log | Check org/folder-level bindings and group bindings |
| AWS IAM / IAM Identity Center | Detach policy / remove from group; Identity Center: remove account assignment (permission set) | | CloudTrail `DetachUserPolicy`, `RemoveUserFromGroup`, `DeleteAccountAssignment` | Existing role sessions continue: pair with deny-on-token-issue-time (`session-revocation-action`) |
| CyberArk / PAM | Remove safe member / revoke platform access | JIT access requests | Vault audit | Terminate active PSM sessions |
| JumpCloud | Remove admin role / remove from privileged group | | Directory insights | |

## Last-admin rules
- Entra/M365: keep ≥ 2 enabled Global Administrators that are not break-glass, plus 2 break-glass accounts.
- Google Workspace: keep ≥ 2 Super Admins.
- AD: never empty Domain Admins / Enterprise Admins of working accounts during an incident; the built-in
  Administrator account is not a substitute if its password is unknown.
- Okta: keep ≥ 2 Super Administrators.
