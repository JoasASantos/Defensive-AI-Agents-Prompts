# Abnormal Security query cookbook

Abnormal has no query language. You query it with **API filters** (`filter=<key> gte <iso> lte <iso>` plus field
params on `/threats`, JSON `filters` on `POST /search`) and aggregate client-side, or with the SIEM copy of the
Threat Log. Run via the MCP server (describe the filter) or `scripts/abnormal_security_api.py`.
Filter keys per endpoint (from the OpenAPI spec): `/threats` `receivedTime`, `latestTimeRemediated`;
`/cases` `lastModifiedTime`; `/abusecampaigns` `lastReportedTime`, `receivedTime`; `/vendor-cases`
`firstObservedTime`, `lastModifiedTime`; `/auditlogs` `timestamp`.

| # | Question | Call |
|---|---|---|
| 1 | All threats received in the last 24 h | `threats --since 24h` (then `threat <id>` per campaign) |
| 2 | BEC attacks this week | `threats --since 7d --attack-type "Social Engineering (BEC)"` |
| 3 | Everything a suspicious sender sent (not only flagged) | `search --since 7d --sender-email attacker@example.com` |
| 4 | Who received a phishing URL | `search --since 7d --body-link "https://login-portal.example"` |
| 5 | Messages carrying an attachment hash | `search --since 30d --attachment-md5-hash <md5>` |
| 6 | Messages from a sending IP | `search --since 7d --sender-ip 203.0.113.7` |
| 7 | Find a message by Internet Message-ID from a user report | `search --since 30d --internet-message-id "<abc@mail.example>"` |
| 8 | Who clicked a rewritten link (and clicked through) | `clicks --since 48h --event-type Clickthrough` → match `link` with the threat's `urls` |
| 9 | Clicks for one recipient | `clicks --since 7d --recipient jdoe@example.com` |
| 10 | Open ATO cases changed recently | `cases --since 7d` → `case <id>`, `case-analysis <id>` |
| 11 | Sign-in context for an ATO suspect (30 days) | `employee-logins jdoe@example.com`, `employee-identity jdoe@example.com` |
| 12 | User-reported campaigns (AI Security Mailbox) | `campaigns --since 7d` → `campaign <id>` |
| 13 | Vendor email compromise cases | `vendor-cases --filter "lastModifiedTime gte 2026-12-01T00:00:00Z"` |
| 14 | Was this message auto-remediated / restored by a user? | `remediation-history <abxMessageIdStr>`; in `threat <id>` check `remediationStatus`, `autoRemediated`, `postRemediated`, `customerOverride` |
| 15 | Who changed Abnormal settings / ran remediations in the portal | `audit --since 30d` (filter client-side on `action`, `category`) |

Client-side aggregation example (threats per attack type in 24 h):
```bash
python3 scripts/abnormal_security_api.py threats --since 24h --limit 200 | jq -r '.[].threatId' |
  while read t; do python3 scripts/abnormal_security_api.py threat "$t" --limit 1; done |
  jq -s 'map(.messages[0].attackType) | group_by(.) | map({type: .[0], count: length})'
```

## SIEM equivalents (Abnormal data ingested)

Microsoft Sentinel (Abnormal Security connector; tables `ABNORMAL_THREAT_MESSAGES_CL`, `ABNORMAL_CASES_CL`:
column names vary by connector version, `TODO-verify`):
```kql
ABNORMAL_THREAT_MESSAGES_CL
| where TimeGenerated > ago(7d)
| summarize recipients=dcount(recipientAddress_s), msgs=count() by threatId_g, attackType_s, fromAddress_s
| order by recipients desc
```
Splunk (Abnormal add-on; sourcetype `TODO-verify` for your app version):
```spl
index=email sourcetype="abnormal*" attackType="Social Engineering (BEC)"
| stats dc(recipientAddress) as recipients values(subject) as subjects by fromAddress, threatId
```
Correlate with IdP sign-ins (Entra/Okta) for the same `recipientAddress` after `clickedTime` to spot credential phish success.
