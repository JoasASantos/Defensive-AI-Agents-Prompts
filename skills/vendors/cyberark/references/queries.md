# CyberArk query cookbook

CyberArk has no query language of its own. Two sources:
1. **REST filters** (`search`, `filter` on `/Accounts`, `/Users`, `/LiveSessions`): run with
   `scripts/cyberark_api.py` or the MCP tools (`search_accounts`, `list_sessions_by_filter`).
2. **Vault and PTA syslog in the SIEM** (CEF, vendor `Cyber-Ark`, product `Vault` / `PTA`): where audit questions
   are answered. Field names depend on the add-on / parser: `TODO-verify` against your schema.

CEF Vault events carry a numeric event code in `signature_id` / `cs*` fields and a message such as
`Retrieve password`, `Logon`, `Add Safe Member`, `CPM Change Password`, `PSM Connect`. Use the message text
when the code mapping is not known.

## REST / MCP

| # | Question | Command |
|---|---|---|
| 1 | All privileged accounts on a sensitive Safe | `accounts --filter "safeName eq Prod-DomainAdmins"` / MCP `search_accounts` |
| 2 | Accounts for one target host | `accounts --search "dc01.corp.example"` |
| 3 | Accounts not managed by CPM (rotation disabled) | `accounts --limit 5000` → `secretManagement.automaticManagementEnabled == false` / MCP `filter_accounts_by_management_status` |
| 4 | Recent rotation failures | `accounts` → `secretManagement.status == "failure"` and `lastModifiedTime` |
| 5 | Who can use a Safe's accounts | MCP `list_safe_members` on the Safe; flag members with *Retrieve accounts* / *Use accounts* |
| 6 | Active privileged sessions now | `live-sessions --limit 200` / MCP `list_sessions` |
| 7 | Sessions to a crown-jewel target in a window | `live-sessions --search <target> --from-time <epoch> --to-time <epoch>`; MCP `list_sessions_by_filter` |
| 8 | Commands/keystrokes in a session | MCP `list_session_activities <sessionId>` |
| 9 | Suspended vault users (brute force on vault) | `users` → `suspended == true` |
| 10 | Non-component human vault users | `users --filter "componentUser eq false"` |

## SIEM (Vault / PTA syslog)

Splunk (CyberArk add-on, `sourcetype=cyberark:epv:cef`, `TODO-verify` for your add-on version):
```spl
sourcetype="cyberark:epv:cef" ("Retrieve password" OR "Retrieve File")
| stats count dc(dest) as targets values(dest) as accounts by suser, src
| where count > 20 OR targets > 5
```
```spl
sourcetype="cyberark:epv:cef" ("Add Safe Member" OR "Update Safe Member" OR "Add User" OR "Add Owner")
| table _time suser duser act cs2 msg
```
```spl
sourcetype="cyberark:pta*" | stats count by signature, severity, suser, dest | sort - severity
```
Microsoft Sentinel (CEF via AMA, `CommonSecurityLog`):
```kql
CommonSecurityLog
| where DeviceVendor == "Cyber-Ark" and DeviceProduct == "Vault"
| where Activity has_any ("Retrieve password", "Retrieve File")
| summarize n=count(), targets=dcount(DestinationUserName) by SourceUserName, SourceIP, bin(TimeGenerated, 1h)
| where n > 20 or targets > 5
```
```kql
CommonSecurityLog
| where DeviceVendor == "Cyber-Ark" and DeviceProduct == "Vault"
| where Activity in~ ("Logon", "Failure: Logon") or Activity has "Authentication failure"
| summarize fails=countif(Activity has "Fail"), ok=countif(Activity !has "Fail") by SourceUserName, SourceIP, bin(TimeGenerated, 15m)
| where fails > 5 and ok > 0
```
```kql
CommonSecurityLog
| where DeviceVendor == "Cyber-Ark" and DeviceProduct == "PTA"
| project TimeGenerated, Activity, LogSeverity, SourceUserName, DestinationHostName, Message
```

## Hunting ideas
- Retrieve-password outside a ticket or change window, or from an unusual source IP.
- PSM bypass: direct RDP/SSH logons with a vaulted account (in Windows/Linux logs) without a matching `PSM Connect`.
- Safe member added then removed within minutes (quick privilege grab).
- CPM disabled on an account (`Disable automatic management`) shortly before use.
- PTA "Suspected credential theft", "Unmanaged privileged access", "Golden Ticket" alerts.
