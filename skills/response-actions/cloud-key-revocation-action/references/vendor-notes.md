# Cloud key revocation: per-provider notes

No provider is required. Map `cloud.disable_key` and `cloud.quarantine_resource` in `capabilities.yaml`.
Names below are commonly documented actions; confirm them against current provider documentation.

| Provider | Disable credential | Cut existing sessions / tokens | Verify | Caveats |
|---|---|---|---|---|
| AWS IAM user key | `aws iam update-access-key --access-key-id <ID> --status Inactive --user-name <U>` | Inline deny on user and assumed roles with `aws:TokenIssueTime` condition (role console: "Revoke active sessions" adds `AWSRevokeOlderSessions`) | `get-access-key-last-used`; CloudTrail `errorCode` `InvalidClientTokenId` / `AccessDenied` | STS sessions from `GetSessionToken` up to 36 h; `GetFederationToken` sessions need deny on the user; root keys: delete via root only |
| AWS roles (instance/assumed) | n/a (no static key) | Same `AWSRevokeOlderSessions` deny | CloudTrail | EC2 instance-profile creds stolen: also use `cloud-resource-quarantine-action`; consider SCP for org-wide |
| Azure app registration / SP | Remove client secret or certificate (`az ad app credential delete --id <appId> --key-id <keyId>`); or disable SP (`accountEnabled=false`) | Disable SP blocks new tokens; existing access tokens valid until expiry (~60–90 min); CAE-aware resources may revoke sooner | Entra service principal sign-in logs: failures with `AADSTS7000215`/`7000222` | Managed identities have no exportable secret: abuse means workload compromise; use workload quarantine |
| Azure Storage account keys / SAS | Rotate (regenerate) key1/key2 (this invalidates account SAS signed with it) | Revoke user-delegation keys | Storage logs 403 | Regeneration breaks every consumer of that key |
| GCP service account key | `gcloud iam service-accounts keys disable <KEY_ID> --iam-account <SA>` | Disable SA (`gcloud iam service-accounts disable`) to stop short-lived tokens minted from it | Cloud Audit Logs `status.code=7/16` for the SA | Org policy `iam.disableServiceAccountKeyCreation` prevents re-creation; tokens live ≤ 1 h by default |
| OCI API signing key / auth token | Delete API key (no inactive state) or deactivate user | Deactivate user / remove group membership | Audit service: `NotAuthenticated` | Record fingerprint before deletion; deletion here is the only "disable" and needs that noted in approval |
| GitHub / SaaS tokens (adjacent) | Revoke PAT / app installation token | n/a | Audit log | Out of contract scope: produce operator steps |

## AWS session-cutoff deny (attach to the user and each affected role)
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "IRRevokeOlderSessions",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*",
    "Condition": {"DateLessThan": {"aws:TokenIssueTime": "<CUTOFF_ISO8601_UTC>"}}
  }]
}
```
Remove it only after the longest possible session lifetime has passed (≥ 36 h) and the investigation agrees.

## Deny-all quarantine (when the principal itself must stop now)
AWS: attach `AWSCompromisedKeyQuarantineV2`/V3 managed policy (AWS-provided for exposed keys) or an explicit
`Deny *`. Azure: disable SP. GCP: disable SA. Always record the pre-state policy list for rollback.

## Persistence patterns to look for (by the compromised principal)
AWS: `CreateAccessKey`, `CreateUser`, `CreateLoginProfile`, `UpdateLoginProfile`, `AttachUserPolicy`,
`PutUserPolicy`, `CreateRole`, `UpdateAssumeRolePolicy`, `CreatePolicyVersion`, `ImportKeyPair`,
`CreateOpenIDConnectProvider`, `CreateSAMLProvider`. Azure: `Add service principal credentials`,
`Update application – Certificates and secrets management`, `Add app role assignment to service principal`,
`Add owner to application`. GCP: `google.iam.admin.v1.CreateServiceAccountKey`, `SetIamPolicy`,
`CreateServiceAccount`. OCI: `UploadApiKey`, `CreateUser`, `AddUserToGroup`.
