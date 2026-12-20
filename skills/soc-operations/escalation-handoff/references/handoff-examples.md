# Handoff examples and templates

All values below are fictional and use documentation ranges / `example` domains.

## 1. Bad vs good BLUF

**Bad:** "Suspicious PowerShell on a host, please check. Possibly malicious. User says it was them."

**Good:** "Confirmed (medium confidence) malicious encoded PowerShell on WS-0142 (finance workstation, user
jdoe, standard privilege) at 2026-12-18T14:02:11Z that downloaded a second stage from hxxp://203.0.113[.]9/a.ps1
and beaconed every ~60 s until 14:40Z. Not contained. Ask: approve isolation of WS-0142 (tier C) and check
whether jdoe's credentials were used elsewhere — N1 has no access to IdP logs."

## 2. Good timeline excerpt

| Time (UTC) | Source | Entity | Event | Ref |
|---|---|---|---|---|
| 2026-12-18T13:58:40Z | email.search | jdoe | Received "Invoice 4471" with `invoice_4471.zip` from billing[@]acme-invoices[.]example | msg-id `<abc@…>` |
| 2026-12-18T14:01:55Z | edr.process_tree | WS-0142 | `explorer.exe` → `wscript.exe invoice_4471.js` from `%TEMP%\Rar$…` | edr evt 88123 |
| 2026-12-18T14:02:11Z | edr.process_tree | WS-0142 | `wscript.exe` → `powershell.exe -nop -w hidden -enc …` (**first known bad**) | edr evt 88131 |
| 2026-12-18T14:02:13Z | edr.search_telemetry | WS-0142 | HTTP GET 203.0.113[.]9/a.ps1 (200, 41 KB) | net evt 99120 |
| 2026-12-18T14:03:10Z | edr.get_alert | WS-0142 | Alert "Suspicious encoded PowerShell" raised (**detected**) | ALR-5521 |
| 2026-12-18T14:21:00Z | [response] | WS-0142 | N1 enriched IOCs; 203.0.113[.]9 malicious (2 TI sources) | ioc-enrichment run 14:20Z |
| 2026-12-18T14:25:00Z | [response] | jdoe | User contacted; **claims** they opened an invoice expecting a delivery | call, N1 analyst A |

Dwell time so far: first known bad 14:02:11Z → now; detection lag 59 s.

## 3. "Already done — do not repeat" example

- **Queries:** KQL `DeviceNetworkEvents | where RemoteIP == "203.0.113.9" …` over 7 d → 1 host (WS-0142), 38
  connections. KQL `EmailEvents | where SenderFromAddress == "billing@acme-invoices.example"` over 14 d → 6 recipients,
  5 delivered, 1 junked.
- **Lookups:** TI (2 sources) at 14:20Z: 203.0.113[.]9 = C2 tag; hash of `a.ps1` unknown; sandbox **not** run
  (sample not yet collected).
- **Actions:** alert ALR-5521 set to "In progress". No containment executed. Isolation requested from
  on-duty N2 at 14:28Z (pending).
- **Contacts:** user jdoe (14:25Z), manager not yet informed.

## 4. Receiver-specific BLUF templates

- **N2:** "<verdict>/<severity> on <entity>. Done: <triage summary>. Need: <deeper analysis X> because <gap>."
- **IR:** "<n> hosts / <n> identities affected; containment <state>; crown jewels at risk: <…>; evidence
  preserved: <…>. Decision needed: <containment/scope>."
- **Identity team:** "Account <upn> (<privilege>) likely compromised since <UTC> (evidence: <…>). Ask: revoke
  sessions + reset credentials (tier C), review MFA methods added after <UTC>."
- **Cloud team:** "Access key <id prefix>… for <principal> used from <ASN/country> at <UTC> calling <APIs>.
  Ask: disable key (tier C), review resources created after <UTC>."
- **Legal/HR:** "Factual summary: on <date>, <data type> associated with <role/team> was <transferred/accessed>
  via <channel>. Volume: <…>. No conclusions on intent. Investigation contact: <…>."
- **External (MSSP/IR retainer):** "TLP:AMBER. Org sector, affected asset types, timeline, IOCs, containment state;
  internal names replaced by role labels unless the contract allows sharing."

## 5. Chat notification templates

```
[ESCALATION][HIGH] Case <id> → N2 | Encoded PowerShell + C2 on WS-0142 (finance) | Not contained |
Pending approval: isolate WS-0142 | Package: <case link>
```
```
[ESCALATION][CRITICAL] Case <id> → IR | Ransomware precursors on FS-02 (file server) | vssadmin shadow deletion 15:10Z |
Paging on-call requested — awaiting human confirmation | Package: <case link>
```

## 6. Common reasons N2 sends escalations back (avoid them)
1. No raw evidence; only the analyst's interpretation.
2. Queries missing, so results cannot be reproduced.
3. Times in local time without zone, or mixed zones.
4. "User confirmed it's fine" used as the basis for a verdict.
5. Indicators defanged in JSON (breaks automation) or refanged in text (unsafe to click).
6. Actions taken but not recorded (e.g. host already rebooted, destroying volatile evidence).
7. Escalated without stating what is being asked of the receiver.
