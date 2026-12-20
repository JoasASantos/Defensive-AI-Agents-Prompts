# Google SCC: query pack

Three query surfaces:
- **SCC findings filter** (AIP-160): `findings --filter`, MCP `search_findings(custom_filter=...)`, console
  Findings query editor. Fields: `state`, `severity`, `category`, `finding_class`, `mute`, `resource.type`,
  `resource.project_display_name`, `event_time`, `source_properties.*`, `security_marks.marks.*`.
  (The API docs show camelCase in places, e.g. `resourceName`, `eventTime`; both spellings appear in Google examples:
  TODO-verify per field.)
- **Cloud Asset Inventory query**: `assets --query`, `iam --query`.
- **Cloud Logging query language**: `logs --filter`, Logs Explorer. For history, the same logs in BigQuery (SQL).

## SCC findings

1. **Active critical/high threats (ETD, CTD, VMTD)**
```
state="ACTIVE" AND finding_class="THREAT" AND (severity="CRITICAL" OR severity="HIGH") AND -mute="MUTED"
```

2. **Misconfigurations on public exposure (Security Health Analytics)**
```
state="ACTIVE" AND finding_class="MISCONFIGURATION" AND (category="PUBLIC_BUCKET_ACL" OR category="OPEN_FIREWALL" OR category="PUBLIC_IP_ADDRESS" OR category="PUBLIC_SQL_INSTANCE")
```

3. **Findings on one project**
```
state="ACTIVE" AND resource.project_display_name="prod-payments"
```

4. **Vulnerabilities with known exploits / CVE** (`finding_class="VULNERABILITY"`; CVE in `vulnerability.cve.id`)
```
state="ACTIVE" AND finding_class="VULNERABILITY" AND severity="CRITICAL"
```
Then rank by `attackExposure.score` (`--order-by "attackExposure.score desc"`, Premium/Enterprise).

5. **Service-account key and IAM anomalies (ETD)**
```
state="ACTIVE" AND (category:"Persistence: IAM Anomalous Grant" OR category:"Initial Access: Account Disabled Hijacked" OR category:"Credential Access")
```
Category strings vary by detector version: list exact ones with `group_findings` / `findings:group` by `category` first.

6. **Kubernetes / container threats (CTD)**
```
state="ACTIVE" AND finding_class="THREAT" AND resource.type="google.container.Cluster"
```
(resource.type value TODO-verify; alternative: `category:"Added Binary Executed"` / `category:"Reverse Shell"`.)

7. **Muted findings review (mute abuse check)**
```
mute="MUTED" AND finding_class="THREAT"
```

## Cloud Asset Inventory

8. **Public IAM bindings**: `iam --query 'policy:(allUsers OR allAuthenticatedUsers)'`
9. **Who holds Owner / Editor**: `iam --query 'policy:(roles/owner OR roles/editor)'`
10. **External VMs**: `assets --asset-type compute.googleapis.com/Instance --query 'networkInterfaces.accessConfigs.natIP:*'`
    (searchable field support TODO-verify; fallback: list instances and filter locally)
11. **Resources by owner label**: `assets --query 'labels.owner:jdoe'`

## Cloud Logging (audit logs)

12. **Admin Activity by a principal**
```
logName:"cloudaudit.googleapis.com%2Factivity" AND protoPayload.authenticationInfo.principalEmail="suspect@example.com"
```

13. **IAM policy changes and SA key creation**
```
logName:"cloudaudit.googleapis.com%2Factivity" AND (protoPayload.methodName="SetIamPolicy" OR protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey")
```

14. **Defense evasion: logging sinks or audit config tampering**
```
protoPayload.methodName=("google.logging.v2.ConfigServiceV2.DeleteSink" OR "google.logging.v2.ConfigServiceV2.UpdateSink" OR "SetIamPolicy") AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*
```
(`auditConfigDeltas` path TODO-verify; the sink methods are standard.)

15. **Data Access to a bucket from an unexpected IP** (Data Access logs must be on)
```
logName:"cloudaudit.googleapis.com%2Fdata_access" AND resource.type="gcs_bucket" AND resource.labels.bucket_name="finance-exports" AND NOT protoPayload.requestMetadata.callerIp:"10."
```

## BigQuery (exported logs / findings)
```sql
SELECT timestamp, protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       protopayload_auditlog.methodName AS method, protopayload_auditlog.requestMetadata.callerIp AS ip
FROM `PROJECT.DATASET.cloudaudit_googleapis_com_activity_*`
WHERE _TABLE_SUFFIX >= FORMAT_DATE('%Y%m%d', DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY))
  AND protopayload_auditlog.methodName IN ('SetIamPolicy', 'google.iam.admin.v1.CreateServiceAccountKey')
ORDER BY timestamp DESC
```
