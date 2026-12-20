# Microsoft Purview query cookbook

Three dialects:
- **Purview Audit search filters** (Graph `auditLog/queries` or the portal Audit search): structured filters, no
  aggregation. Run with `microsoft_purview_api.py audit-search ...` and aggregate the JSON client-side.
- **Graph OData `$filter`** on `alerts_v2`.
- **KQL** when audit/DLP data is in Defender XDR advanced hunting (`CloudAppEvents`, `DataSecurityEvents` where
  available) or Microsoft Sentinel (`OfficeActivity`, `PurviewDataSensitivityLogs`): table availability depends on
  licence and connectors, `TODO-verify` against your schema.

Operation names come from the Purview audit activities list:
https://learn.microsoft.com/en-us/purview/audit-log-activities . They are case-sensitive in some workloads.

## Audit search (script)

| # | Question | Command |
|---|---|---|
| 1 | DLP rule matches for a user (Exchange, SharePoint/OneDrive, endpoint) | `audit-search --since 7d --operation DLPRuleMatch --user jdoe@contoso.com` (endpoint DLP also logs activity operations under `--record-type dlpEndpoint`) |
| 2 | Endpoint DLP: files copied to USB / cloud / printed | `audit-search --since 7d --record-type dlpEndpoint --user jdoe@contoso.com` → group by `auditData.Operation` (`FileCopiedToRemovableMedia`, `FileUploadedToCloud`, `FilePrinted`: `TODO-verify` names in your tenant) |
| 3 | Users overriding DLP policy tips (justifications) | `audit-search --since 30d --operation DLPRuleUndo` and `--keyword override` (`TODO-verify` operation name) |
| 4 | Mass download from SharePoint/OneDrive | `audit-search --since 2d --operation FileDownloaded,FileSyncDownloadedFull --user jdoe@contoso.com` → count per hour |
| 5 | External sharing of files | `audit-search --since 7d --operation AnonymousLinkCreated,SharingInvitationCreated,AddedToSecureLink` |
| 6 | Sensitivity label downgraded or removed | `audit-search --since 30d --operation SensitivityLabelRemoved,SensitivityLabelUpdated,FileSensitivityLabelChanged` |
| 7 | Mailbox items accessed (BEC / data theft scope) | `audit-search --since 7d --operation MailItemsAccessed --user victim@contoso.com` (needs Audit Premium) |
| 8 | Inbox rules and forwarding created | `audit-search --since 30d --operation New-InboxRule,Set-InboxRule,UpdateInboxRules,Set-Mailbox` |
| 9 | Emails sent to personal addresses | `audit-search --since 14d --operation Send --user jdoe@contoso.com --keyword gmail.com` (keyword matches `auditData` only) |
| 10 | Activity from one IP | `audit-search --since 7d --ip 203.0.113.7` |
| 11 | eDiscovery searches and exports (insider abusing eDiscovery) | `audit-search --since 30d --operation SearchCreated,SearchExported,SearchExportDownloaded,PurgeCompleted` (`TODO-verify` names) |
| 12 | DLP policy changes | `audit-search --since 30d --operation New-DlpComplianceRule,Set-DlpComplianceRule,Remove-DlpComplianceRule,Set-DlpCompliancePolicy` |
| 13 | Audit logging tampering | `audit-search --since 30d --operation Set-AdminAuditLogConfig,Set-MailboxAuditBypassAssociation` |

## Graph alerts `$filter`

| # | Question | Command |
|---|---|---|
| 14 | Open high-severity DLP alerts | `dlp-alerts --since 7d --status new` then filter `severity == high`, or `alerts --service-source dataLossPrevention` |
| 15 | DLP alerts already classified true positive | `$filter=serviceSource eq 'dataLossPrevention' and classification eq 'truePositive'` |
| 16 | Insider Risk alerts (if exported to Defender) | `alerts --since 30d --product "Insider Risk"` (`TODO-verify` productName) |

## Management Activity API (DLP.All)
`activity --content-type DLP.All --since 24h` returns DLP events with `PolicyDetails[].Rules[].ConditionsMatched.SensitiveInformation[]`
(SIT IDs, counts, confidence). Resolve SIT GUIDs with `/resources/dlpSensitiveTypes`. Matched values appear only
with `ActivityFeed.ReadDlp`: do not request it unless needed.

## KQL equivalents

Defender XDR advanced hunting (`CloudAppEvents`, Microsoft Defender for Cloud Apps connector for Microsoft 365):
```kql
CloudAppEvents
| where Timestamp > ago(7d)
| where ActionType in ("FileDownloaded","FileSyncDownloadedFull")
| summarize files=dcount(ObjectName), events=count() by AccountDisplayName, bin(Timestamp, 1h)
| where files > 200
```
Microsoft Sentinel (`OfficeActivity`, Microsoft 365 connector):
```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules")
| extend p = tostring(Parameters)
| where p has_any ("ForwardTo","RedirectTo","ForwardAsAttachmentTo","DeleteMessage","MoveToFolder")
| project TimeGenerated, UserId, ClientIP, Operation, p
```
Sentinel DLP (Microsoft 365 connector puts DLP in `OfficeActivity` with `RecordType` DLP; column names vary, `TODO-verify`):
```kql
OfficeActivity
| where TimeGenerated > ago(7d) and Operation == "DLPRuleMatch"
| summarize matches=count() by UserId, OfficeWorkload
| top 20 by matches
```
