# Mimecast query cookbook

Mimecast has no query language: you combine **endpoint + filters** and post-process the JSON (`jq`), or query the
SIEM where Mimecast logs are ingested. Field names follow the TTP log and Message Finder responses (`field-map.md`);
check them against a sample from your tenant.

Alias: `mc="python3 skills/vendors/mimecast/scripts/mimecast_api.py"`

## 1. Users who clicked a malicious URL (last 24 h)
```bash
$mc url-logs --since 24h --scan-result malicious \
 | jq -r '.items[] | [.date, .userEmailAddress, .url, .action, .adminOverride, .userOverride] | @tsv'
```
`action` = `allow` with `userOverride` set means the user clicked through a warning: highest priority.

## 2. Every click on one domain (scope a campaign)
```bash
$mc url-logs --since 7d | jq --arg d "evil.example" '[.items[] | select(.url|test($d))] | group_by(.userEmailAddress) | map({user: .[0].userEmailAddress, clicks: length, actions: (map(.action)|unique)})'
```

## 3. Malicious attachments detected by sandbox, with hashes
```bash
$mc attachment-logs --since 3d --result malicious \
 | jq -r '.items[] | [.date, .senderAddress, .recipientAddress, .fileName, .fileHash, .actionTriggered, .definition] | @tsv'
```
Feed `fileHash` (SHA-256) to `edr.file_prevalence`.

## 4. Impersonation (BEC) hits tagged malicious
```bash
$mc impersonation-logs --since 7d --tagged-malicious \
 | jq -r '.items[] | [.eventTime, .senderAddress, .recipientAddress, .subject, (.identifiers|join(",")), .action] | @tsv'
```

## 5. Trace all messages from a sender (delivery status)
```bash
$mc message-search --from attacker@example.net --since 7d --reason "IR-1234" \
 | jq -r '.items[] | [.received, .senderAddress, (.to|tostring), .subject, .status, .route, .id] | @tsv'
```

## 6. Trace by subject or by URL in body
```bash
$mc message-search --subject "Invoice overdue" --since 7d --reason "IR-1234"
$mc message-search --url "evil.example/login" --since 7d --reason "IR-1234"
```

## 7. Messages from a sending IP
```bash
$mc message-search --sender-ip 203.0.113.10 --since 7d --reason "IR-1234"
```

## 8. Was a specific Message-ID delivered, held or rejected?
```bash
$mc message-search --message-id "<abc123@mail.example.net>" --since 30d --reason "IR-1234" | jq '.items[] | {status, route, to}'
```

## 9. Held messages for one recipient (pre-release review)
```bash
$mc message-search --to user@corp.example --status held --since 7d --reason "Release review"
```

## 10. Existing remediation incidents (did someone already purge this?)
```bash
$mc remediation-incidents --since 30d | jq '.items[] | {code, type, reason, created, searchCriteria, removed, restored}'
```
(Keys `TODO-verify` against your response.)

## 11. Daily click verdicts (dashboard metric)
```bash
$mc url-logs --since 7d | jq -r '.items | group_by(.date[0:10]) | map({day: .[0].date[0:10], total: length, malicious: map(select(.scanResult=="malicious"))|length})'
```

## 12. Top targeted recipients of impersonation (VIP list check)
```bash
$mc impersonation-logs --since 30d | jq -r '[.items[].recipientAddress] | group_by(.) | map({r: .[0], n: length}) | sort_by(-.n) | .[:20]'
```

## SIEM-side equivalent (KQL example; table names depend on the connector, `TODO-verify`)
```kql
MimecastTTPUrl_CL                              // TODO-verify table name (Sentinel Mimecast connector)
| where TimeGenerated > ago(30d) and scanResult_s == "malicious"
| summarize clicks=count(), urls=make_set(url_s, 10) by userEmailAddress_s
| order by clicks desc
```
