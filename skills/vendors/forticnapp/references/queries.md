# FortiCNAPP query cookbook (LQL and API search filters)

Two ways to ask questions:
- **API search filters** for `POST /api/v2/<Resource>/search` and the `forticnapp_*_search` MCP tools:
  `{"timeFilter": {...}, "filters": [{"field", "expression", "value"}], "returns": [...]}`. Max 7 days per request.
- **LQL** (Lacework Query Language) for everything else, run with `POST /api/v2/Queries/execute`
  (script `lql`), the console (**Policies → Queries / LQL editor**, `TODO-verify` menu path) or
  `lacework query run`.

## LQL essentials

```
Query_Name {                 -- name optional when sent to Queries/execute
    source { DATASOURCE alias [with OTHER_DATASOURCE] [, array_to_rows(alias.JSON_COL) elem] }
    filter { FIELD = 'value' and OTHER like '%x%' and J:json.path::String rlike 'regex' and X is null }
    return distinct { FIELD, OTHER as RENAMED }
}
```
- Keywords are case-insensitive; strings in single quotes. Operators: `=`, `<>`, `like` (`%` wildcard), `rlike`
  (POSIX extended regex), `is null`, `in`, `and`, `or`, `not` (see the LQL Operators page for the full list).
- JSON columns: `EVENT:eventName`, nested `EVENT:requestParameters.userName`, quoted keys
  `EVENT:"RESOURCE_TAG"."aws:cloudformation:stack-name"`, casts `::String`.
- `with` joins datasources like a left outer join (keys are matched by the datasource relationships, e.g. `MID`).
- The time range is **not** in the query: pass `StartTimeRange` / `EndTimeRange` arguments (the script does).
- Field names: datasource metadata in the LQL reference ("Datasource Metadata") and `GET /api/v2/Datasources/<name>`
  (script `datasources <name>`). Validate a query with `POST /api/v2/Queries/validate` before relying on it.

Datasources used below (names and fields from the FortiCNAPP LQL reference, checked 2026-12):
`LW_HE_PROCESSES`, `LW_HE_MACHINES`, `LW_HE_FILES`, `LW_HE_USERS`, `LW_HA_DNS_REQUESTS`,
`LW_HA_CONNECTION_SUMMARY`, `LW_HA_USER_LOGINS`, `LW_HA_SSH_LOGINS`, `LW_HA_FILE_CHANGES`, `CloudTrailRawEvents`,
`LW_ACT_GCP_ACTIVITY`, `LW_ACT_K8S_AUDIT`, `LW_CE_IDENTITIES`, `LW_CFG_AWS_EC2_INSTANCES`.
Azure activity log datasource name: `TODO-verify` (run `datasources` and look for an Azure activity source).

## API search filters (MCP / script)

| # | Question | Tool / endpoint | Body (besides `timeFilter`) |
|---|---|---|---|
| F1 | Open critical alerts | `forticnapp_alerts_search` / `alerts` | `filters: [{severity eq Critical}, {status eq Open}]` |
| F2 | Alerts of one type | `forticnapp_alerts_search` | `[{"field": "alertType", "expression": "eq", "value": "SuspiciousUserFailedLogin"}]` |
| F3 | Machine by hostname | `forticnapp_entities_machines_search` / `host` | `[{"field": "hostname", "expression": "eq", "value": "ip-10-0-1-5"}]` |
| F4 | Hosts exposed to a CVE | `forticnapp_vulnerabilities_hosts_search` / `vulns --cve` | `[{"field": "vulnId", "expression": "eq", "value": "CVE-2024-3094"}]` |
| F5 | Hosts with a vulnerable package | `forticnapp_vulnerabilities_hosts_search` | `[{"field": "featureKey.name", "expression": "rlike", "value": ".*openssl.*"}]` |
| F6 | CloudTrail CreateTags activity | `cloud-activities` | `[{"field": "entityMap.API", "expression": "rlike", "value": ".*CreateTags.*"}]` |
| F7 | Failed AWS compliance checks | `compliance --dataset AwsCompliance` | `--filter status:eq:NonCompliant` (`TODO-verify` status values) |
| F8 | EC2 instances in a region | `forticnapp_inventory_search` / `inventory --csp AWS` | `[{"field": "resourceRegion", "expression": "eq", "value": "us-east-2"}]` |

## LQL hunts

### L1. Process tree around one process (Linux/Windows agent)
```
{
    source { LW_HE_PROCESSES }
    filter { MID = 123456789 and (PID_HASH = 'abc...' or PPID_HASH = 'abc...') }
    return distinct { PROCESS_START_TIME, MID, PID, PID_HASH, PPID, PPID_HASH, USERNAME, EXE_PATH, CMDLINE, CWD }
}
```
Walk upward by querying `PID_HASH = <PPID_HASH of the anchor>`; children are `PPID_HASH = <anchor PID_HASH>`.
`PID_HASH` is stable for one process instance; never join on the OS `PID` alone. (`MID` type: number, `TODO-verify`.)

### L2. Shells and script interpreters spawned with download or encoded payloads (T1059, T1105)
```
{
    source { LW_HE_PROCESSES }
    filter { CMDLINE rlike '.*(curl|wget).*\\|.*(sh|bash).*'
             or CMDLINE rlike '.*base64 (-d|--decode).*'
             or CMDLINE rlike '.*powershell.*-(e|enc|encodedcommand) .*' }
    return distinct { PROCESS_START_TIME, MID, USERNAME, EXE_PATH, CMDLINE }
}
```

### L3. Crypto-miner indicators (T1496)
```
{
    source { LW_HE_PROCESSES }
    filter { EXE_PATH rlike '.*(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing).*'
             or CMDLINE rlike '.*(stratum\\+tcp|--donate-level|pool\\.).*' }
    return distinct { PROCESS_START_TIME, MID, USERNAME, EXE_PATH, CMDLINE }
}
```

### L4. Who resolved a suspicious domain (T1071.004)
```
{
    source { LW_HA_DNS_REQUESTS }
    filter { HOSTNAME rlike '(^|.*\\.)evil-domain\\.example$' }
    return distinct { MID, HOSTNAME, HOST_IP_ADDR, SRV_IP_ADDR }
}
```

### L5. Machines that connected to an IP (join to host names)
```
{
    source { LW_HA_CONNECTION_SUMMARY C with LW_HE_MACHINES M }
    filter { C.ENDPOINT_DETAILS:dst_ip_addr::String = '203.0.113.7' }
    return distinct { M.MID, M.HOSTNAME, C.SRC_ENTITY_TYPE, C.SRC_ENTITY_ID, C.NUM_CONNS }
}
```
(Join keys between these datasources follow the documented relationships; `TODO-verify` in your tenant, the
Fortinet community example joins them on `MID`.)

### L6. Hash prevalence: where does this file exist (T1204)
```
{
    source { LW_HE_FILES }
    filter { FILEDATA_HASH = '<sha256>' }
    return distinct { MID, PATH, OWNER_USERNAME, SIZE, FILE_MODIFIED_TIME }
}
```

### L7. Interactive and SSH logins to a host (T1021.004, T1078)
```
{
    source { LW_HA_USER_LOGINS }
    filter { MID = 123456789 }
    return distinct { LOGIN_TIME, LOGOFF_TIME, EVENT_TYPE, USERNAME, HOSTNAME, IP_ADDR, TTY }
}
```
For key fingerprints use `LW_HA_SSH_LOGINS` (`USERNAME`, `IP_ADDR`, `FINGERPRINT_OPENSSH_SHA256`).

### L8. Persistence: changes under cron, systemd and SSH keys (T1053.003, T1543.002, T1098.004)
```
{
    source { LW_HA_FILE_CHANGES }
    filter { PATH rlike '^/(etc/cron.*|var/spool/cron/.*|etc/systemd/system/.*|root/\\.ssh/authorized_keys|home/[^/]+/\\.ssh/authorized_keys)$' }
    return distinct { ACTIVITY_START_TIME, MID, PATH, ACTIVITY, FILEDATA_HASH }
}
```

### L9. New IAM access keys and console logins without MFA (AWS, T1098.001, T1078.004)
```
{
    source { CloudTrailRawEvents }
    filter { EVENT_NAME in ('CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile')
             or (EVENT_NAME = 'ConsoleLogin' and EVENT:additionalEventData.MFAUsed::String = 'No') }
    return distinct { EVENT_TIME, EVENT_NAME, EVENT:userIdentity.arn::String as ACTOR,
                      EVENT:sourceIPAddress::String as SRC_IP, ERROR_CODE }
}
```

### L10. CloudTrail defense evasion: logging and guardrails turned off (T1562.008)
```
{
    source { CloudTrailRawEvents }
    filter { EVENT_NAME in ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors',
                            'DeleteDetector', 'DisableSecurityHub', 'DeleteFlowLogs', 'DeleteConfigurationRecorder')
             and ERROR_CODE is null }
    return distinct { EVENT_TIME, EVENT_SOURCE, EVENT_NAME, EVENT:userIdentity.arn::String as ACTOR,
                      EVENT:sourceIPAddress::String as SRC_IP }
}
```

### L11. All actions by one AWS principal (scope a compromised key)
```
{
    source { CloudTrailRawEvents }
    filter { EVENT:userIdentity.accessKeyId::String = 'AKIA...' }
    return distinct { EVENT_TIME, EVENT_SOURCE, EVENT_NAME, EVENT:awsRegion::String as REGION,
                      EVENT:sourceIPAddress::String as SRC_IP, ERROR_CODE }
}
```

### L12. GCP: IAM policy changes and service-account key creation (T1098)
```
{
    source { LW_ACT_GCP_ACTIVITY }
    filter { EVENT_NAME rlike '.*(SetIamPolicy|CreateServiceAccountKey)$' and ERROR_CODE is null }
    return distinct { EVENT_TIME, PROJECT_ID, EVENT_SOURCE, EVENT_NAME,
                      EVENT:protoPayload.authenticationInfo.principalEmail::String as ACTOR }
}
```
(JSON path inside `EVENT` follows the GCP audit log layout; `TODO-verify` against a sample row.)

### L13. Kubernetes: exec into pods and new cluster-admin bindings (T1609, T1078.001)
```
{
    source { LW_ACT_K8S_AUDIT }
    filter { (EVENT_URI rlike '.*/pods/[^/]+/exec.*')
             or (EVENT_NAME = 'create' and EVENT_URI rlike '.*clusterrolebindings.*'
                 and EVENT_OBJECT:roleRef.name::String = 'cluster-admin') }
    return distinct { USER_NAME, USER_GROUPS, CLUSTER_ID, EVENT_URI, EVENT_NAME, EVENT_SOURCE }
}
```
(Column names from the "Exposed Kubernetes dashboard" example; the verb is exposed through the documented
example's filters, `TODO-verify` whether it is `EVENT_NAME` or a JSON field in your tenant.)

### L14. Unused or over-privileged cloud identities (CIEM)
```
{
    source { LW_CE_IDENTITIES }
    filter { PROVIDER_TYPE = 'AWS' }
    return distinct { PRINCIPAL_ID, NAME, DOMAIN_ID, LAST_USED_TIME, CREATED_TIME, METRICS }
}
```

Replace placeholder values before running. Never paste attacker-controlled strings into `rlike` unescaped.
