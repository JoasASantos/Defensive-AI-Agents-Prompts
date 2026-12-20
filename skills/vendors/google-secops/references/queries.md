# Google SecOps query cookbook (UDM search and YARA-L 2.0)

Set the time range outside the query (UI picker, `search_udm` start/end, or API `timeRange`). Field names follow
the UDM schema; check them against your parsers with `find_udm_field_values` before trusting a zero result.
Replace values in `<>`.

## UDM search

1. **All process launches on a host**
```
metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "<host>" nocase
```

2. **Process tree pivot: children of a suspicious parent**
```
metadata.event_type = "PROCESS_LAUNCH" AND principal.process.file.full_path = /\\(winword|excel|outlook|powerpnt)\.exe$/ nocase
AND target.process.file.full_path = /\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/ nocase
```

3. **Encoded PowerShell**
```
metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /\s-(e|en|enc|enco|encod|encode|encodedcommand)\s/ nocase
AND target.process.file.full_path = /powershell|pwsh/ nocase
```

4. **Hash prevalence across the fleet**
```
target.process.file.sha256 = "<sha256>" OR target.file.sha256 = "<sha256>"
```

5. **DNS lookups for a domain (and subdomains)**
```
metadata.event_type = "NETWORK_DNS" AND network.dns.questions.name = /(^|\.)<domain\.tld>$/ nocase
```

6. **Connections to an IP**
```
metadata.event_type = "NETWORK_CONNECTION" AND target.ip = "<ip>"
```

7. **Failed then successful logons for a user (password spray / brute force follow-up)**
```
metadata.event_type = "USER_LOGIN" AND target.user.userid = "<user>" nocase
```
Sort by time and look for `security_result.action = "BLOCK"` followed by `"ALLOW"` from the same `principal.ip`.

8. **Logons from a new country for a user** (review `principal.ip_geo_artifact.location.country_or_region`)
```
metadata.event_type = "USER_LOGIN" AND target.user.email_addresses = "<user@domain>" AND security_result.action = "ALLOW"
```

9. **Privileged group changes**
```
metadata.event_type = "GROUP_MODIFICATION" AND target.group.group_display_name = /admin/ nocase
```

10. **New service or scheduled task creation (Windows)**
```
metadata.product_event_type = /^(7045|4697|4698)$/
```

11. **LSASS access (credential dumping)**
```
target.process.file.full_path = /\\lsass\.exe$/ nocase AND metadata.event_type = "PROCESS_OPEN"
```

12. **Cloud console logins without MFA (GCP/Workspace/Okta as parsed)**
```
metadata.event_type = "USER_LOGIN" AND extensions.auth.mechanism != "MFA"
```
(`extensions.auth.*` population depends on the parser: verify.)

13. **Data staging: archive tools**
```
metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /(7z|rar|winrar|tar|zip).*\s(a|-a|-c|cvf|czf)\s/ nocase
```

## YARA-L 2.0 rule template

```
rule suspicious_office_child_shell {
  meta:
    author = "blue-team"
    description = "Office application spawning a script interpreter"
    severity = "HIGH"
    mitre_attack_technique = "T1204.002"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    $e.principal.process.file.full_path = /\\(winword|excel|powerpnt|outlook)\.exe$/ nocase
    $e.target.process.file.full_path = /\\(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$/ nocase
    $e.principal.hostname = $host
  match:
    $host over 10m
  outcome:
    $risk_score = 70
    $cmd = array_distinct($e.target.process.command_line)
  condition:
    $e
}
```

### Threshold rule (brute force)
```
rule many_failed_logins_then_success {
  meta:
    severity = "MEDIUM"
  events:
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $fail.target.user.userid = $user
    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $ok.target.user.userid = $user
    $fail.metadata.event_timestamp.seconds < $ok.metadata.event_timestamp.seconds
  match:
    $user over 30m
  condition:
    #fail >= 10 and $ok
}
```

### Using a reference list
```
$e.target.ip in %blocked_ips
```

Always retrohunt a new rule (`create_retrohunt`) before enabling alerting.
