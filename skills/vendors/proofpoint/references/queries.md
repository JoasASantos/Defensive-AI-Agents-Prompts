# Proofpoint TAP query cookbook

TAP has no query language. Questions are answered by **picking the right endpoint and filters**, then filtering the
JSON locally (`jq` below) or in the SIEM where TAP events are ingested. Field names come from the TAP SIEM API JSON
(see `field-map.md`). Run `scripts/proofpoint_api.py` or the matching MCP tool; check results against your tenant.

Script alias used below: `pp="python3 skills/vendors/proofpoint/scripts/proofpoint_api.py"`

## 1. Who clicked a malicious URL and was allowed through (last 24 h)
```bash
$pp siem --kind clicks-permitted --since 24h \
 | jq -r '.clicksPermitted[] | [.clickTime, .recipient, .clickIP, .url, .classification, .threatID] | @tsv'
```
MCP: `proofpoint_tap_get_clicks_permitted`. Highest-priority list for N1: each row is a user who reached a known-bad URL.

## 2. Threat messages that were delivered (not blocked)
```bash
$pp siem --kind messages-delivered --since 24h \
 | jq -r '.messagesDelivered[] | [.messageTime, .sender, (.recipient|join(",")), .subject, .threatsInfoMap[0].classification, .threatsInfoMap[0].threatID] | @tsv'
```

## 3. Everything for one recipient (scope a phishing report)
```bash
$pp siem --kind all --since 3d \
 | jq --arg u "user@example.com" '[.messagesDelivered[], .messagesBlocked[], .clicksPermitted[], .clicksBlocked[]]
      | map(select((.recipient|tostring|ascii_downcase|contains($u)) ))'
```

## 4. Every recipient of the same threat (blast radius)
```bash
$pp siem --kind all --since 7d \
 | jq --arg t "$THREAT_ID" '[.messagesDelivered[], .messagesBlocked[]]
      | map(select(any(.threatsInfoMap[]?; .threatID==$t))) | map({recipient, messageTime, sender, subject, QID, GUID})'
```

## 5. Same sender or reply-to across messages (BEC pivot)
```bash
$pp siem --kind all --since 7d \
 | jq --arg s "attacker@example.net" '[.messagesDelivered[], .messagesBlocked[]]
      | map(select(.sender==$s or .headerFrom==$s or .replyToAddress==[$s] or (.replyToAddress|tostring|contains($s))))'
```

## 6. Delivered attachments by hash (feed EDR prevalence)
```bash
$pp siem --kind messages-delivered --since 24h \
 | jq -r '.messagesDelivered[] | .messageParts[]? | select(.disposition=="attached") | [.filename, .sha256, .md5, .contentType] | @tsv' | sort -u
```
Then run `edr.file_prevalence` on each `sha256`.

## 7. Threats later reclassified as false positive (tuning / release review)
```bash
$pp siem --kind all --since 2d --threat-status falsePositive
```

## 8. Sandbox evidence for a threat (what does it do?)
```bash
$pp forensics --threat-id "$THREAT_ID" | jq '.reports[]?.forensics[]? | {type, display, what}'
```
Budget: 50 calls per `threatId` per 24 h.

## 9. Campaign attribution and sibling threats
```bash
$pp threat "$THREAT_ID" | jq '{name, status, category, severity, campaignId, actors, families}'
$pp campaign "$CAMPAIGN_ID" | jq '{name, actors, families, malware, techniques, campaignMembers: [.campaignMembers[]? | {id, threat, type}]}'
```

## 10. Very Attacked People and repeat clickers (awareness targeting)
```bash
$pp vap --window 30 --size 50 | jq -r '.users[] | [.identity.emails[0], .threatStatistics.attackIndex] | @tsv'
$pp top-clickers --window 30 | jq -r '.users[] | [.identity.emails[0], .clickStatistics.clickCount] | @tsv'
```
(`identity`, `threatStatistics`, `clickStatistics` keys: `TODO-verify` against your tenant's response.)

## 11. Decode a rewritten URL from a user report
```bash
$pp decode-url "https://urldefense.com/v3/__https://example.com/a__;!!XYZ$"
```

## 12. Blocked vs permitted click ratio per day (dashboard metric)
```bash
for k in clicks-permitted clicks-blocked; do $pp siem --kind $k --since 7d | jq --arg k $k '._meta.counts + {kind:$k}'; done
```

## SIEM-side equivalents
If TAP is ingested in a SIEM, run the same questions there over longer history (TAP only keeps 7 days via API).
Table and sourcetype names depend on the connector (Sentinel Proofpoint TAP connector, Splunk Proofpoint TAP add-on,
Elastic `proofpoint_tap` integration): **check the local schema**. Example in KQL, table name `TODO-verify`:
```kql
ProofPointTAPClicksPermittedV2_CL      // TODO-verify table name in your workspace
| where TimeGenerated > ago(30d)
| summarize clicks=count(), urls=make_set(url, 20) by recipient
| order by clicks desc
```
