# Tuning patterns

## 1. Clustering fields by domain

| Domain | Primary fields | Secondary fields |
|---|---|---|
| Endpoint process | parent name, process name, normalized command line, signer subject + validity, executable path | user type (service/admin/standard), host group, grandparent |
| Endpoint file/registry | target path (normalized), initiating process + signer | host group |
| Identity | application, client app/protocol, source ASN, device compliance, user group | country, auth method |
| Cloud API | principal (role/session name pattern), API call, source (service vs IP), user agent family | region, account |
| Network/IDS | signature ID, src subnet, dst service, direction | port, JA3/JA4 |
| WAF | rule ID, URI path template, parameter name, src (scanner/partner/CDN), response code | method, host |
| DLP | policy + classifier, channel, destination domain/app, sender department | file type, volume band |

## 2. Normalization before clustering (regex tokens)

| Pattern | Replace with |
|---|---|
| GUID `[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}` | `<GUID>` |
| User profile path `C:\\Users\\[^\\]+\\` | `C:\Users\<USER>\` |
| Temp/random names `\\(Temp|tmp)\\[^\\]+\.(tmp|ps1|bat)` | `\Temp\<RAND>.<ext>` |
| Hex blobs `0x[0-9a-fA-F]{6,}` / long digits `\d{5,}` | `<HEX>` / `<NUM>` |
| Version numbers `\d+\.\d+\.\d+(\.\d+)?` in paths | `<VER>` |
| IPs / hostnames | `<IP>` / `<HOST>` (keep subnet separately if relevant) |
| Dates/times | `<DATE>` |

After normalization, identical strings across many hosts indicate software behaviour; high entropy that
survives normalization indicates generated payloads (suspicious, do not exclude).

## 3. Good vs bad exclusions

| Scenario | Bad (reject) | Good |
|---|---|---|
| Updater runs encoded PowerShell | `process.name != "powershell.exe"` | parent = `<updater>.exe` AND parent signer = `<Vendor Inc>` (trusted) AND parent path = `C:\Program Files\<Vendor>\…` AND normalized cmd = `<exact>` |
| Backup agent reads LSASS-adjacent data | exclude `svc_backup` user | exclude `SourceImage` exact path + signer + GrantedAccess value on backup server group only |
| Scanner triggers WAF SQLi | allowlist `/api/*` | allowlist scanner source IPs (owned, static) for that rule ID only, during scan window |
| Impossible travel from corporate VPN | suppress rule for all users | add corporate egress ranges as known locations; keep rule for other IPs |
| Dev tools spawning shells | exclude `node.exe` parent globally | exclude on developer host group + parent path in approved install dir + child `cmd.exe /c <exact build script>` |
| DLP on uploads to partner | exclude channel "web" | exclude destination tenant/domain of contracted partner for specific classifier + sender group, with expiry |
| Admin RMM tool | exclude RMM binary name | exclude RMM signed binary + org's tenant ID/instance URL in command line; alert on any other tenant |

## 4. Platform notes (examples, verify for your product)

- **SIEM (KQL/SPL/ES|QL rules):** implement as a watchlist/lookup-based filter with owner and expiry columns,
  not hard-coded strings, so exclusions are reviewable and expire automatically.
- **Sigma:** add a named `filter_<reason>` selection and `condition: selection and not 1 of filter_*`; keep
  filters in the rule file under version control.
- **EDR:** prefer "suppress alert for this exact IOA/behaviour + command line + host group" over global
  path/process exclusions, which also disable prevention and telemetry on some platforms.
- **WAF:** prefer rule-specific exceptions scoped to one parameter/URI over disabling the rule or the whole
  policy for a path.
- **DLP:** prefer adding exact trusted destinations per policy over lowering classifier confidence globally.

## 5. Change request template

```
Title: [Tuning] <rule name> — <short change> (risk <score>)
Rule: <id/name/version>   Owner: <team>   Platform: <…>
Intent: This rule detects <behaviour> (ATT&CK <ID>).
Problem: <n> alerts / <period>, <x>% FP/BTP, analyst cost ≈ <alerts × avg minutes> min.
Root cause: <cluster explanation with evidence>.
Change: <exact diff of logic, or exclusion entry with fields>.
Back-test (<period>): removes <n> (<x>%) alerts; TPs lost 0 (list checked: <ids>); shadow events <n>.
Risk: score <n> — <factors>. Abuse scenario considered: <how an attacker could use this exclusion> → mitigated by <…>.
Positive test: <test that must still alert, e.g. replay of TP <id> or Atomic test <id>>.
Rollback: <revert commit / remove watchlist rows>.
Expiry / review: <date>.
Reviewers: <detection engineer>, <SOC lead>.   Approver: <name>.
```

## 6. Periodic exclusion review checklist
- Exclusion still matching anything? (0 hits in 90 days → remove.)
- Owner still in role? Asset group membership still accurate?
- Expired? Renew only with fresh evidence.
- Did the excluded binary's signer, path or version scheme change?
- Any TP or incident since creation that involved the excluded entity?
