# Sender block: per-vendor notes

No vendor is required; map `email.block_sender` in `capabilities.yaml`. Names below are as commonly shown in
consoles and APIs: confirm against your version's documentation (limits and precedence change).

| Platform | Block action | Where | Notes / precedence pitfalls |
|---|---|---|---|
| Microsoft 365 / Defender for Office 365 | Tenant Allow/Block List → Domains & addresses → Block (`New-TenantAllowBlockListItems -ListType Sender -Block`) | Defender portal / Exchange Online PowerShell | Entries support expiry (`-ExpirationDate` or `-NoExpiration`); list size limits apply; transport rules with SCL -1 and allow entries can bypass; also check "Allowed senders" in anti-spam policies |
| Exchange Online (mail flow rule) | Transport rule "sender domain is" → reject/quarantine | EAC / `New-TransportRule` | Use when TABL limits are hit or for "quarantine + banner" on partner addresses |
| Google Workspace | Admin console → Gmail → Spam, phishing and malware → Blocked senders (address lists) | Admin console | Takes effect within up to 1 h; "Bypass" approved sender lists win; use Content compliance for reject vs quarantine |
| Proofpoint (PPS/PoD) | Sender Lists → Blocked Senders (org or user), or Email Firewall rule | Admin UI / API | Org-level safe lists override; use Firewall rule for domain + subdomains |
| Mimecast | Blocked Senders policy / Managed Senders → Block | Admin console / API (`add managed sender`) | Permitted Senders policies take precedence if more specific |
| Cisco Secure Email (ESA/CES) | HAT sender group BLOCKED_LIST / message filter / content filter | Mail policies | Domain vs envelope matching differs by feature |
| Barracuda Email Protection | Sender Policies → Block | Admin console | |
| Check Point Harmony Email | Blocklist / Anti-phishing exceptions → block | Portal | |
| Abnormal Security | Remediation + sender policy (block) | Portal / API | Primarily post-delivery; pair with gateway block |
| Fortinet FortiMail | Block/Safe list (system, domain, personal) | GUI / API | System safe list overrides domain block list |
| Sophos Email / Trend Email Security / Kaspersky Security for Mail Server | Blocked senders list / approved-blocked lists | Console | Check approved lists first |

## Known shared senders (address-level only, never domain-block)
ESPs and notifications: sendgrid.net, mailchimp / mcsv.net, amazonses.com, mailgun.org, sparkpostmail.com;
e-signature: docusign.net, echosign.com / adobesign; collaboration: sharepointonline.com,
microsoftonline.com notifications, google.com (Forms, Drive sharing), dropbox.com, box.com; ticketing/CRM:
zendesk.com, salesforce.com, hubspot; freemail: gmail.com, googlemail.com, outlook.com, hotmail.com,
live.com, yahoo.com, icloud.com, aol.com, proton.me, gmx, mail.ru, yandex, regional ISPs.

## Message trace for verification
- M365: Message trace / `Get-MessageTraceV2` (or `EmailEvents` in Advanced Hunting).
- Google: Email Log Search (Admin console) / BigQuery Gmail logs.
- Gateways: message tracking/log search with the sender filter and disposition column.
