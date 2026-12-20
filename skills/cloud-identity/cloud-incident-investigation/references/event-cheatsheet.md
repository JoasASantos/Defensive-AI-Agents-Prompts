# Cloud event cheat sheet

High-signal control-plane and data-plane events per cloud, the ATT&CK technique they usually map to, and the
fields to check. None of these is malicious on its own: judge against the principal's baseline, change
tickets and IaC pipelines. Event names are as emitted by the provider; field names are the provider's raw
JSON paths (your SIEM may flatten or rename them).

## AWS (CloudTrail)

Key fields: `eventTime`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`, `userAgent`,
`userIdentity.{type,arn,accessKeyId,principalId,sessionContext.sessionIssuer.arn,sessionContext.attributes.mfaAuthenticated}`,
`recipientAccountId`, `requestParameters`, `responseElements`, `errorCode`, `errorMessage`, `readOnly`,
`eventCategory` (`Management` / `Data` / `Insight`), `tlsDetails.clientProvidedHostHeader`, `vpcEndpointId`.

| Event (eventSource) | Phase | ATT&CK | What to check |
|---|---|---|---|
| `GetCallerIdentity` (sts) | Discovery | T1087.004 | First call from a new IP: classic "is this key valid?" test of a leaked key |
| `ListUsers`, `ListRoles`, `GetAccountAuthorizationDetails`, `ListAttachedUserPolicies` (iam) | Discovery | T1087.004, T1069.003 | Burst across many services within minutes; `AccessDenied` ratio |
| `DescribeInstances`, `ListBuckets`, `DescribeRegions`, `DescribeDBInstances` | Discovery | T1580, T1526, T1619 | Calls in regions the account never uses |
| `ConsoleLogin` (signin) | Initial access | T1078.004 | `additionalEventData.MFAUsed`, `responseElements.ConsoleLogin`, root vs IAM user, source IP |
| `CreateAccessKey` (iam) | Persistence | T1098.001 | `requestParameters.userName` ≠ caller → key minted for someone else |
| `CreateUser`, `CreateLoginProfile`, `UpdateLoginProfile` | Persistence | T1136.003, T1098 | New console password on a programmatic user |
| `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `AddUserToGroup` | Priv-esc | T1098.003 | `policyArn` = `AdministratorAccess` / `*:*` inline policy |
| `CreatePolicyVersion` (+ `setAsDefault=true`), `SetDefaultPolicyVersion` | Priv-esc | T1098.003 | Self-modifying managed policy |
| `UpdateAssumeRolePolicy` | Persistence | T1098.003 | New external account ID or `"AWS": "*"` in trust |
| `AssumeRole`, `AssumeRoleWithWebIdentity`, `AssumeRoleWithSAML` (sts) | Lateral movement | T1550.001, T1078.004 | `requestParameters.roleArn`, `roleSessionName`, cross-account `recipientAccountId`; chain by `responseElements.credentials.accessKeyId` |
| `GetFederationToken`, `GetSessionToken` | Persistence / evasion | T1550.001 | Long-term key converted to session creds (survives key deactivation until expiry) |
| `CreateOpenIDConnectProvider`, `CreateSAMLProvider`, `UpdateSAMLProvider` | Persistence | T1484.002 | Federation backdoor |
| `PassRole` (implicit) + `CreateFunction`/`UpdateFunctionCode`/`RunInstances` with `iamInstanceProfile` | Priv-esc | T1098.003 | Low-priv user launching compute with a high-priv role |
| `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `PutInsightSelectors` (cloudtrail) | Defense evasion | T1562.008 | Data events removed, trail moved to attacker bucket, multi-region disabled |
| `DeleteDetector`, `UpdateDetector`, `DisassociateFromMasterAccount`, `CreateFilter` (guardduty) | Defense evasion | T1562.001 | Suppression filters with `action=ARCHIVE` |
| `DeleteFlowLogs`, `DeleteConfigRule`, `StopConfigurationRecorder`, `DeleteLogGroup` | Defense evasion | T1562.008 | |
| `LeaveOrganization` (organizations) | Defense evasion | T1562 | Account escaping SCPs |
| `GetSecretValue`, `BatchGetSecretValue` (secretsmanager); `GetParameter(s)` with `withDecryption=true` (ssm) | Credential access | T1555.006 | Count of distinct secrets per principal vs baseline |
| `Decrypt`, `GenerateDataKey` (kms) | Collection | — | Spike from unusual principal; `ScheduleKeyDeletion`/`DisableKey` = impact (T1485/T1486-like) |
| `GetObject`, `CopyObject` (s3, data event) | Collection / exfil | T1530 | Requires data events; volume per principal, `bytesTransferredOut` in `additionalEventData` |
| `PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock`, `PutBucketReplication` | Exfil | T1537, T1530 | Principal `*`, foreign account IDs, replication to external bucket |
| `CreateSnapshot`, `ModifySnapshotAttribute`, `ModifyDBSnapshotAttribute`, `ModifyImageAttribute` | Exfil | T1537 | `createVolumePermission.add` / `attributeName=restore` with foreign account ID or `all` |
| `RunInstances`, `RequestSpotFleet`, `CreateLaunchTemplate`, `RequestServiceQuotaIncrease` | Impact | T1496, T1578.002 | `instanceType` (p*, g*, x*, large c*), count, unusual region, user-data |
| `ModifyInstanceAttribute` (`userData`), `SendCommand`, `StartSession` (ssm) | Execution | T1651 | Commands on many instances; user-data replacement |
| `AuthorizeSecurityGroupIngress` | Defense evasion | T1562.007 | `0.0.0.0/0` on 22/3389/admin ports |
| `CreateLoginProfile`/`ConsoleLogin` by `Root`, `CreateAccessKey` by root | Any | T1078.004 | Root activity: always escalate |
| `PutRolePermissionsBoundary` removed, `DeleteRolePermissionsBoundary` | Priv-esc | T1098.003 | |

GuardDuty finding types worth knowing: `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`,
`.InsideAWS`, `Stealth:IAMUser/CloudTrailLoggingDisabled`, `CryptoCurrency:EC2/BitcoinTool.B!DNS`,
`Exfiltration:S3/AnomalousBehavior`, `Policy:IAMUser/RootCredentialUsage`.

## Azure (Activity Log, Entra ID audit/sign-in)

Key fields (Activity Log): `operationName.value` (`OPERATION_NAME` in some exports), `caller`, `callerIpAddress`,
`claims` (`appid`, `http://schemas.microsoft.com/identity/claims/objectidentifier`, `ipaddr`), `resourceId`,
`status.value`, `subStatus`, `correlationId`, `authorization.scope`, `properties.requestbody`.
Entra audit: `activityDisplayName`, `initiatedBy.user.userPrincipalName` / `initiatedBy.app`, `targetResources`,
`result`. Entra sign-ins: `servicePrincipalSignInLogs` / `managedIdentitySignInLogs` for workload identities.

| Operation | Phase | ATT&CK | What to check |
|---|---|---|---|
| `Microsoft.Authorization/roleAssignments/write` | Priv-esc / persistence | T1098.003 | `roleDefinitionId` (Owner `8e3af657-a8ff-443c-a75c-2fe8c4bcb635`, Contributor `b24988ac-6180-42a0-ab88-20f7382dd24c`, User Access Administrator `18d7d88d-d351-4f5b-a0ab-f8f6b7f4a3c3`), scope (management group / subscription), assignee type |
| `Microsoft.Authorization/elevateAccess/action` | Priv-esc | T1098.003 | Global Admin elevating to User Access Administrator at root `/` |
| `Microsoft.Authorization/roleDefinitions/write` | Priv-esc | T1098.003 | Custom role with `*` actions |
| Entra audit `Add member to role`, `Add eligible member to role` | Priv-esc | T1098.003 | Global/Privileged Role/Application Administrator |
| Entra audit `Add service principal credentials`, `Update application – Certificates and secrets management` | Persistence | T1098.001 | Secret/cert added to an existing app with high Graph permissions |
| Entra audit `Add owner to application`, `Consent to application`, `Add app role assignment to service principal` | Persistence | T1098.003, T1528 | `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `Mail.Read` |
| Entra audit `Set domain authentication`, `Set federation settings on domain` | Persistence | T1484.002 | Federated domain backdoor |
| `Microsoft.KeyVault/vaults/write` (access policy), `Microsoft.KeyVault/vaults/accessPolicies/write` | Priv-esc | T1098 | Caller granting itself `get/list` on secrets |
| Key Vault data plane (`AzureDiagnostics`/`AZKVAuditLogs`): `SecretGet`, `SecretList`, `KeyDecrypt`, `CertificateGet` | Credential access | T1555.006 | Distinct secrets per caller; caller IP outside Azure/corp |
| `Microsoft.Storage/storageAccounts/listKeys/action`, `.../listAccountSas/action` | Credential access | T1552 | Account key grants full data access and bypasses RBAC logging attribution |
| `StorageBlobLogs` `GetBlob` volume; `Microsoft.Storage/storageAccounts/write` with `allowBlobPublicAccess=true` | Exfil | T1530, T1537 | |
| `Microsoft.Compute/snapshots/beginGetAccess/action`, `Microsoft.Compute/disks/beginGetAccess/action` | Exfil | T1537 | SAS URL for disk download |
| `Microsoft.Compute/virtualMachines/runCommand/action`, `Microsoft.Compute/virtualMachines/runCommands/write`, `.../extensions/write` (CustomScriptExtension) | Execution | T1651 | Command content in request body; targets |
| `Microsoft.Compute/virtualMachines/write`, `virtualMachineScaleSets/write` | Impact | T1496 | GPU SKUs (`Standard_N*`), unusual regions, quota requests (`Microsoft.Capacity`) |
| `Microsoft.Insights/diagnosticSettings/delete`, `.../write` | Defense evasion | T1562.008 | Removing export to Log Analytics / storage / Event Hub |
| `Microsoft.Security/pricings/write`, `.../securityContacts/delete` | Defense evasion | T1562.001 | Defender plan downgraded to Free |
| `Microsoft.Network/networkSecurityGroups/securityRules/write` | Defense evasion | T1562.007 | Any-source allow on management ports |
| `Microsoft.Resources/deployments/write` | Execution | — | ARM template deployments from unusual callers |

## GCP (Cloud Audit Logs)

Key fields: `protoPayload.methodName`, `protoPayload.serviceName`, `protoPayload.authenticationInfo.principalEmail`,
`protoPayload.authenticationInfo.serviceAccountKeyName`, `protoPayload.authenticationInfo.serviceAccountDelegationInfo`,
`protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`,
`protoPayload.request`, `protoPayload.serviceData.policyDelta.bindingDeltas` (IAM changes),
`protoPayload.status.code`, `resource.type`, `resource.labels.project_id`, `logName`
(`cloudaudit.googleapis.com%2Factivity` = Admin Activity, always on; `%2Fdata_access` = Data Access, mostly off
by default).

| methodName | Phase | ATT&CK | What to check |
|---|---|---|---|
| `SetIamPolicy` (any service; e.g. `google.iam.admin.v1.SetIamPolicy`, `SetIamPolicy` on projects/folders/orgs) | Priv-esc / persistence | T1098.003 | `bindingDeltas` with `action=ADD`, `role=roles/owner|roles/editor|roles/iam.serviceAccountTokenCreator|roles/iam.securityAdmin`, members from external domains or `allUsers`/`allAuthenticatedUsers` |
| `google.iam.admin.v1.CreateServiceAccountKey` | Persistence | T1098.001 | Keys for SAs that normally use workload identity; caller ≠ SA owner |
| `google.iam.admin.v1.CreateServiceAccount`, `CreateRole`, `UpdateRole` | Persistence / priv-esc | T1136.003, T1098.003 | |
| `GenerateAccessToken`, `GenerateIdToken`, `SignJwt`, `SignBlob` (iamcredentials) | Priv-esc / lateral | T1550.001 | Impersonation chains; Data Access log needed for iamcredentials |
| `v1.compute.instances.setMetadata`, `v1.compute.projects.setCommonInstanceMetadata` | Persistence / execution | T1098.004, T1651 | `ssh-keys`, `startup-script` added |
| `v1.compute.instances.insert`, `beta.compute.instances.insert` | Impact | T1496 | `guestAccelerators`, machine families `a2-`, `a3-`, `g2-`, unusual zones |
| `storage.setIamPermissions`, `storage.buckets.update` | Exfil | T1530 | `allUsers` bindings |
| `storage.objects.get`, `storage.objects.list` (Data Access) | Collection | T1530 | Volume per principal; requires Data Access logs |
| `v1.compute.snapshots.insert`, `v1.compute.images.setIamPolicy`, `v1.compute.snapshots.setIamPolicy` | Exfil | T1537 | Sharing to external principals |
| `google.logging.v2.ConfigServiceV2.DeleteSink`, `UpdateSink`, `DeleteExclusion`/`CreateExclusion`, `UpdateBucket` | Defense evasion | T1562.008 | Exclusion filters that drop audit logs |
| `SetIamPolicy` with `auditConfigDeltas` | Defense evasion | T1562.008 | Data Access logging disabled |
| `google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion` | Credential access | T1555.006 | Data Access log required |
| `io.k8s.*` (GKE) | — | — | Hand off to `kubernetes-security-investigation` |

Security Command Center Event Threat Detection names to recognize: `Persistence: IAM Anomalous Grant`,
`Exfiltration: BigQuery Data Exfiltration`, `Malware: Cryptomining Bad Domain`,
`Defense Evasion: Modify VPC Service Control`, `Initial Access: Leaked Service Account Key`.

## Crypto-mining extras (all clouds)
- DNS / proxy hits to pool domains (patterns: `*pool*`, `xmr*`, `*.nanopool.org`, `*.supportxmr.com`,
  `*.minexmr.com`), Stratum ports 3333/4444/5555/7777/14444/45700, `stratum+tcp://` in user-data.
- Instance user-data or startup scripts downloading `xmrig`, disabling security agents, adding cron jobs.
- CPU sustained > 90% on fleets of new instances; new regions; spot requests at maximum price.
