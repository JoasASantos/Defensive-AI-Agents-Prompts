# Email purge: per-platform notes

No vendor is required. Map `email.search` and `email.purge` in `capabilities.yaml`. Labels are common
console/API names; confirm against your version's documentation (limits change).

| Platform | Dry run / search | Purge action | Soft vs hard | Notes |
|---|---|---|---|---|
| Microsoft Defender for Office 365 (Plan 2) | Threat Explorer / Advanced Hunting `EmailEvents` | Explorer / AH "Take action" → Move to deleted items / Soft delete / Hard delete; Action center tracks it | Soft delete → Recoverable Items (restorable); hard delete → purges | Remediation goes through Action center approval; preferred path for most tenants |
| Exchange Online (Purview) | Content search / `New-ComplianceSearch` + `Start-ComplianceSearch` (count) | `New-ComplianceSearchAction -Purge -PurgeType SoftDelete|HardDelete` | Both | Historical limit: 10 items per mailbox per purge action; large campaigns need repeated actions — check current limits |
| Exchange on-prem | `Search-Mailbox -EstimateResultOnly` (legacy) / compliance search | `-DeleteContent` / compliance search purge | Depends on version | Requires Mailbox Import Export / Discovery roles |
| Google Workspace | Security investigation tool (Gmail log events / Gmail messages) | "Delete messages" (moves to trash) or "Delete permanently"; also "Send to quarantine" | Trash = soft | Investigation tool actions are audited; Vault holds are retained |
| Proofpoint (TRAP / Threat Response) | Smart Search / TRAP incident | Auto-pull / "Pull message" (moves to quarantine) | Quarantine (restorable) | Also follows forwards internally |
| Mimecast | Message Tracking / Threat Remediation | Threat Remediation incident "Remediate" (moves to remediation quarantine) | Restorable | Can run as "notify only" first |
| Cisco Secure Email (Cloud Mailbox / Threat Defense) | Message tracking | Remediation: delete / forward / move | Depends | M365/Exchange integration required |
| Abnormal, Sublime, Material, IRONSCALES, Check Point Harmony Email | Native search | "Remediate"/"Remove from all mailboxes" | Usually move to trash/quarantine (restorable) | API-based; check scope limits |

## Search criteria notes
- `Message-ID` (internet message id) is the strongest single criterion; each recipient copy shares it
  (except when the sender sends separate messages per recipient — then use hash/URL + sender + window).
- Attachment SHA-256 search is supported in Defender (`EmailAttachmentInfo`) and most API-based tools; not in
  plain Exchange content search (use file name + sender + date there).
- Header `From` vs envelope `MAIL FROM` (P1/P2 sender) differ in spoofing; search on both.
- Purview content search KQL syntax: `from:"x@y" AND subject:"exact" AND received>=2026-03-01` — quote exact
  phrases; avoid wildcards.

## Recovery
- Defender/Exchange soft delete: restore from Recoverable Items (user/admin) within retention (default 14 days,
  up to 30 configurable).
- Google: trash 30 days; admin restore of permanently deleted mail is time-limited (check current window).
- Quarantine-based tools: release from remediation quarantine.
