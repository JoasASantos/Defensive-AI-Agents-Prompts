# Email authentication query pack

Table and field names are **examples** from common default schemas (Defender for Office 365 / Sentinel,
Splunk CIM Email, Elastic ECS with an email gateway integration). **Validate every field name and index
against your local schema before running.** Replace `<…>` placeholders.

## 1. Inbound mail claiming our domain that failed DMARC (spoof attempts, last 30 d)

**KQL (Defender XDR `EmailEvents`)**
```kql
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromDomain in~ ("<corp.example>", "<other.example>")
| extend auth = parse_json(AuthenticationDetails)
| where tostring(auth.DMARC) !in ("pass")
| summarize msgs=count(), recipients=dcount(RecipientEmailAddress), first=min(Timestamp), last=max(Timestamp)
    by SenderFromDomain, SenderIPv4, SenderMailFromDomain, tostring(auth.SPF), tostring(auth.DKIM), DeliveryAction
| order by msgs desc
```

**SPL (gateway logs mapped to CIM Email)**
```spl
index=email sourcetype=<gateway> earliest=-30d src_user_domain IN ("<corp.example>")
| rex field=_raw "dmarc=(?<dmarc>\w+)" | rex field=_raw "spf=(?<spf>\w+)" | rex field=_raw "dkim=(?<dkim>\w+)"
| search dmarc!=pass
| stats count AS msgs dc(recipient) AS recipients min(_time) AS first max(_time) AS last BY src_user_domain src spf dkim action
| sort - msgs
```

**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days AND email.from.address LIKE "*@<corp.example>"
| WHERE email.authentication.dmarc != "pass"
| STATS msgs = COUNT(*), recipients = COUNT_DISTINCT(email.to.address) BY source.ip, email.authentication.spf, email.authentication.dkim, event.action
| SORT msgs DESC
```
(`email.authentication.*` is not standard ECS; check your integration's field names.)

## 2. Ingested DMARC aggregate data: sources and alignment per domain

**KQL (custom table from a DMARC connector)**
```kql
DMARC_CL
| where TimeGenerated > ago(30d)
| summarize volume=sum(toint(count_d)),
            aligned=sumif(toint(count_d), dkim_aligned_s == "pass" or spf_aligned_s == "pass")
            by header_from_s, source_ip_s
| extend aligned_rate = round(todouble(aligned)/volume, 3)
| order by volume desc
```

**SPL**
```spl
index=dmarc sourcetype=dmarc:aggregate earliest=-30d
| eval aligned=if(policy_evaluated_dkim="pass" OR policy_evaluated_spf="pass",count,0)
| stats sum(count) AS volume sum(aligned) AS aligned BY header_from source_ip
| eval aligned_rate=round(aligned/volume,3) | sort - volume
```

**ES|QL**
```esql
FROM logs-dmarc-*
| WHERE @timestamp > NOW() - 30 days
| EVAL aligned = CASE(dmarc.dkim_aligned == "pass" OR dmarc.spf_aligned == "pass", dmarc.count, 0)
| STATS volume = SUM(dmarc.count), aligned = SUM(aligned) BY dmarc.header_from, source.ip
| EVAL aligned_rate = ROUND(aligned / volume, 3)
| SORT volume DESC
```

## 3. Outbound legitimate senders failing alignment (internal relays, apps)

**KQL**
```kql
EmailEvents
| where Timestamp > ago(14d) and EmailDirection == "Outbound"
| extend auth = parse_json(AuthenticationDetails)
| where tostring(auth.DKIM) != "pass"
| summarize msgs=count() by SenderFromDomain, SenderIPv4, SenderMailFromDomain
| order by msgs desc
```
SPL / ES|QL: same pattern as query 1 with direction = outbound.

## 4. DNS changes to authentication records (if resolver/DNS-provider audit logs are ingested)
```spl
index=dns OR index=cloud_audit earliest=-90d ("_dmarc" OR "_domainkey" OR "v=spf1" OR "_mta-sts")
| table _time user action query record_value
```
