# Read-only configuration exports

All commands below only read. Run them with a read-only/auditor role where possible.

## Exchange Online PowerShell (ExchangeOnlineManagement module)
```powershell
Get-TransportRule | Select Name,State,Mode,Priority,SetSCL,SetHeaderName,SetHeaderValue,RedirectMessageTo,BlindCopyTo,AddToRecipients,`
  SenderDomainIs,FromAddressContainsWords,HeaderContainsMessageHeader,HeaderContainsWords,ExceptIfSenderDomainIs,WhenChanged,Description |
  Export-Csv rules.csv -NoTypeInformation
Get-InboundConnector | Select Name,Enabled,ConnectorType,SenderDomains,SenderIPAddresses,RestrictDomainsToIPAddresses,RestrictDomainsToCertificate,TlsSenderCertificateName,RequireTls,WhenChanged
Get-OutboundConnector | Select Name,Enabled,SmartHosts,TlsSettings,RecipientDomains,UseMXRecord,WhenChanged
Get-HostedContentFilterPolicy | Select Name,AllowedSenders,AllowedSenderDomains,BlockedSenders,BlockedSenderDomains
Get-HostedConnectionFilterPolicy | Select Name,IPAllowList,EnableSafeList
Get-TenantAllowBlockListItems -ListType Sender
Get-HostedOutboundSpamFilterPolicy | Select Name,AutoForwardingMode
Get-RemoteDomain | Select DomainName,AutoForwardEnabled
Get-Mailbox -ResultSize Unlimited | Where {$_.ForwardingSmtpAddress -or $_.ForwardingAddress} | Select UserPrincipalName,ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward
Get-ExoPhishSimOverrideRule; Get-PhishSimOverridePolicy; Get-SecOpsOverridePolicy
Get-JournalRule
```
Inbox rules at scale: `Get-InboxRule -Mailbox <upn>` per mailbox (throttled), or the unified audit log
operations `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`.

## Google Workspace
Admin console → Apps → Google Workspace → Gmail: Routing, Compliance (content/attachment compliance),
Spam/phishing/malware (approved senders lists, "bypass spam filter" settings), Hosts (outbound gateways),
Default routing. Per-user forwarding: Admin console reports or the Gmail API `users.settings.forwardingAddresses`
and `users.settings.filters` (read scopes). Admin audit: Reporting → Audit → Admin log (Gmail settings changes).

## Secure email gateways (vendor-neutral checklist)
Export: policy routes, safe/allow lists (global and per-user), bypass/"no scan" policies, impersonation
exceptions, URL rewrite exclusions, attachment sandbox exclusions, relay/IP allow, admin audit log (90 d).
