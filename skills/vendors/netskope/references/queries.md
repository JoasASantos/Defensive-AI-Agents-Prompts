# Netskope queries

Two places to ask questions:
1. **REST v2 datasearch** (`netskope_api.py events <type> --query "..."`), Skope IT style expressions.
2. **SIEM** with Netskope Log Streaming / Cloud Exchange data (SPL shown; index and sourcetype names vary:
   the Splunk add-on uses `sourcetype=netskope:*`, `TODO-verify` in your environment).

Field names are the Netskope event fields (`user`, `app`, `activity`, `alert_type`, `policy`, `action`,
`instance_id`, `object`, `file_type`, `md5`, `domain`, `url`, `srcip`, `dstip`, `access_method`). Check the
event schema in your tenant before relying on a field.

## Q1. All alerts for a user (24 h)
```
events alert   --query "user eq 'jdoe@corp.example'" --since 24h
```

## Q2. DLP alerts by policy and app (7 d) — aggregate
```
events alert --since 7d --query "alert_type eq 'DLP'" --fields "count_total:count(_id)" --groupbys "policy,app"
```

## Q3. Uploads to personal / unsanctioned instances (T1567.002)
```
events application --since 7d --query "activity eq 'Upload' and instance_id ne 'corp-tenant-id'"
```
Replace `corp-tenant-id` with your sanctioned instance IDs; also check `app_tags` / `ccl` for risk.

## Q4. Mass download or delete by one user (UBA style)
```spl
index=netskope sourcetype="netskope:application" earliest=-24h activity IN ("Download","Delete")
| stats count dc(object) as files by user, app, activity | where files > 100 | sort - files
```

## Q5. Who visited a malicious URL or domain
```
events page --since 7d --query "domain eq 'evil.example'"
```
```spl
index=netskope sourcetype="netskope:web" earliest=-7d (domain="evil.example" OR url="*evil.example*")
| stats count values(action) as action min(_time) as first by user, srcip
```

## Q6. Malware alerts and spread of the same hash
```
events alert --since 7d --query "alert_type eq 'malware' and md5 eq '0123456789abcdef0123456789abcdef'"
```

## Q7. Malsite alerts allowed (policy gap)
```
events alert --since 24h --query "alert_type eq 'malsite' and action eq 'allow'"
```

## Q8. Compromised credential alerts
```
events alert --since 30d --query "alert_type eq 'Compromised Credential'"
```
(Alert type spelling varies by API: `compromisedcredential` in dataexport, display name in datasearch: `TODO-verify`.)

## Q9. Logins to a SaaS app from new countries
```spl
index=netskope sourcetype="netskope:application" activity=Login earliest=-30d
| stats earliest(_time) as first values(src_country) as countries by user, app
| where first > relative_time(now(), "-24h")
```

## Q10. Sharing externally (public links or external domains)
```
events application --since 7d --query "activity eq 'Share' and app in ('Box','Google Drive','Microsoft OneDrive for Business')"
```
Then filter on `to_user` / `shared_with` domains outside the company.

## Q11. Non-web network traffic through Cloud Firewall / NPA
```
events network --since 24h --query "action eq 'allow' and dstport ne 443 and dstport ne 80"
```

## Q12. Admin audit: policy or URL list changes (7 d)
```
events audit --since 7d --query "audit_log_event like 'policy'"
```

## Dashboard tiles (aggregates)
- Alerts per type per day: `events alert --fields "count_total:count(_id)" --groupbys "alert_type"`.
- Top apps by uploaded bytes: SIEM `stats sum(bytes) by app, activity`.
- DLP incidents by severity and status: `events incident --groupbys "severity,status"` (`TODO-verify` fields).
