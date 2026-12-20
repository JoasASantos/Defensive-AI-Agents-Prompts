# Dialect cheatsheet

Operator and function equivalents for the common building blocks of hunting queries. Syntax reflects
current documented versions; older platform versions may lack functions (noted). `\|` inside table cells
is a literal pipe. **Always validate on the target platform** (see the validation test in `SKILL.md`).

Legend: **CS** = case-sensitive, **CI** = case-insensitive.

## 1. Filters

| Operation | KQL | SPL | ES\|QL | EQL | Lucene / Kibana KQL | Sigma |
|---|---|---|---|---|---|---|
| equals (CS) | `f == "x"` | `\| where f=="x"` | `f == "x"` | `f == "x"` | `f:"x"` on keyword | `f\|cased: x` (Sigma 2) |
| equals (CI) | `f =~ "x"` | `f="x"` (search) | `TO_LOWER(f) == "x"` | `f : "x"` | lowercase-normalized field only | `f: x` (default CI) |
| contains | `f contains "x"` (substring, CI); `has` (whole term, CI, faster) | `f="*x*"` | `f LIKE "*x*"` (CS) | `f : "*x*"` | `f:*x*` (leading wildcard may be disabled) | `f\|contains: x` |
| starts with | `f startswith "x"` | `f="x*"` | `f LIKE "x*"` / `STARTS_WITH(f,"x")` | `startsWith~(f,"x")` / `f : "x*"` | `f:x*` | `f\|startswith: x` |
| ends with | `f endswith "x"` | `f="*x"` | `f LIKE "*x"` / `ENDS_WITH(f,"x")` | `endsWith~(f,"x")` / `f : "*x"` | `f:*x` | `f\|endswith: x` |
| regex | `f matches regex "re"` (RE2, unanchored) | `\| regex f="re"` / `where match(f,"re")` (PCRE, unanchored) | `f RLIKE "re"` (Lucene regex, **anchored**) | `f regex~ "re"` (anchored) | `f:/re/` (anchored) | `f\|re: 're'` (`\|re\|i` CI) |
| in list | `f in~ ("a","b")` (CI) / `in` (CS) | `f IN ("a","b")` | `f IN ("a","b")` (CS) | `f : ("a","b")` / `in~` | `f:(a OR b)` | list of values |
| CIDR | `ipv4_is_in_range(f,"10.0.0.0/8")` | `\| where cidrmatch("10.0.0.0/8",f)` / `f=10.0.0.0/8` (search on IP) | `CIDR_MATCH(f,"10.0.0.0/8")` | `cidrMatch(f,"10.0.0.0/8")` | `f:"10.0.0.0/8"` (ip type) | `f\|cidr: 10.0.0.0/8` |
| field exists | `isnotempty(f)` | `f=*` / `isnotnull(f)` | `f IS NOT NULL` | `f != null` | `_exists_:f` / `f:*` | `f\|exists: true` (Sigma 2) |
| negation | `not(...)`, `!=`, `!contains`, `!in~` | `NOT f="x"` (keeps events without f) vs `f!="x"` (drops them) | `NOT`, `!=` (null rows dropped) | `not`, `!=` | `NOT` | `not` in condition |
| time window | `where Timestamp > ago(24h)` | `earliest=-24h latest=now` | `WHERE @timestamp > NOW() - 24 hours` | API/UI time filter | time picker | rule scheduling (`timeframe` in correlation) |

| Operation | YARA-L 2.0 | LogScale CQL | S1QL 2.0 / PowerQuery | QRadar AQL | osquery SQL |
|---|---|---|---|---|---|
| equals (CS) | `$e.f = "x"` | `f="x"` | `f = "x"` | `f = 'x'` | `f = 'x'` |
| equals (CI) | `$e.f = "x" nocase` | `f=/^x$/i` | `f in:anycase ("x")` | `f ILIKE 'x'` | `f = 'x' COLLATE NOCASE` / `lower(f)='x'` |
| contains | `re.regex($e.f, `x`)` / `strings.contains($e.f,"x")` | `f="*x*"` / `f=/x/` | `f contains:anycase "x"` | `f ILIKE '%x%'` | `f LIKE '%x%'` (CI for ASCII) |
| starts with | `re.regex($e.f, `^x`)` | `f="x*"` | `f matches "^x.*"` | `f ILIKE 'x%'` | `f LIKE 'x%'` |
| ends with | `re.regex($e.f, `x$`)` | `f="*x"` | `f matches ".*x$"` | `f ILIKE '%x'` | `f LIKE '%x'` |
| regex | `re.regex($e.f, `re`)` (RE2, unanchored) | `f=/re/` (`/i` flag) | `f matches "re"` | `f MATCHES 're'` / `IMATCHES` (Java, full match) | `regex_match(f,'re',0) IS NOT NULL` |
| in list | `$e.f in %ref_list` or `or` chain | `in(f, values=["a","b"], ignoreCase=true)` | `f in:anycase ("a","b")` | `f IN ('a','b')` / `REFERENCESETCONTAINS('set', f)` | `f IN ('a','b')` |
| CIDR | `net.ip_in_range_cidr($e.f,"10.0.0.0/8")` | `cidr(f, subnet="10.0.0.0/8")` | `f in:cidr? (verify)`; else regex on prefix | `INCIDR('10.0.0.0/8', f)` | `in_cidr_block('10.0.0.0/8', f)` |
| field exists | `$e.f != ""` | `f=*` | `f = *` (verify) | `f IS NOT NULL` | `f IS NOT NULL` |
| negation | `not`, `!=` | `!f="x"` / `not` | `not`, `!=` | `NOT` | `NOT` |
| time window | rule `match` window (≤ 48 h) + run frequency | UI/API time range | UI/API time range | `LAST 24 HOURS` / `START … STOP …` | event tables `time` column; state tables are point-in-time |

## 2. Aggregation, ordering, enrichment, correlation

| Operation | KQL | SPL | ES\|QL | YARA-L 2.0 | LogScale CQL | PowerQuery | AQL |
|---|---|---|---|---|---|---|---|
| count by | `summarize n=count() by f` | `stats count AS n BY f` | `STATS n = COUNT(*) BY f` | `match: $f over 1h` + `outcome: $n = count($e.metadata.id)` | `groupBy([f], function=count(as=n))` | `\| group n = count() by f` | `SELECT f, COUNT(*) AS n … GROUP BY f` |
| distinct count | `dcount(f)` (HLL approx) | `dc(f)` (exact) | `COUNT_DISTINCT(f)` (approx) | `count_distinct($e.f)` | `count(f, distinct=true)` | `estimate_distinct(f)` (verify) | `UNIQUECOUNT(f)` |
| list values | `make_set(f, 10)` | `values(f)` | `VALUES(f)` | `array_distinct($e.f)` | `collect([f])` | `array_agg_distinct(f)` (verify) | — |
| time bucket | `bin(Timestamp, 1h)` | `bin _time span=1h` / `timechart span=1h` | `DATE_TRUNC(1 hour, @timestamp)` / `BUCKET(@timestamp, 1 hour)` | match window | `bucket(span=1h)` / `timeChart(span=1h)` | `timebucket` (verify) | `DATEFORMAT(starttime,'yyyy-MM-dd HH')` |
| top / rare | `top 10 by n` / `order by n asc` | `top limit=10 f` / `rare f` | `SORT n DESC \| LIMIT 10` | — | `top(f, limit=10)` / `sort(_count, order=asc)` | `\| sort -n \| limit 10` | `ORDER BY n DESC LIMIT 10` |
| lowercase | `tolower(f)` | `lower(f)` | `TO_LOWER(f)` | `strings.to_lower($e.f)` | `lower(f)` | `lower(f)` | `LOWER(f)` |
| regex extract | `extract("re(x)",1,f)` | `rex field=f "(?<x>re)"` | `GROK f "%{…:x}"` / `DISSECT` | `re.capture($e.f, `re(x)`)` | `regex("(?<x>re)", field=f)` | `\| parse` (verify) | custom property / `REPLACEALL` |
| lookup table | `lookup` / `_GetWatchlist()` | `lookup <file> f OUTPUT g` | `LOOKUP JOIN idx ON f` (8.18+/9.x) / `ENRICH` | `%reference_list` / data tables | `match(file="x.csv", field=f)` | lookup tables (verify) | reference sets/maps |
| join | `join kind=inner (…) on f` (default `innerunique` dedups left side) | `join type=inner f [search …]` (subsearch limits) | not supported except `LOOKUP JOIN` | multi-event rule with shared placeholder var | `join(…)` / `defineTable()` + `match()` | `\| join` (verify) | limited; use CRE rules |
| ordered sequence | `scan` operator or join + time diff | `transaction` / `streamstats` (approx) | use EQL | events + `$e1.metadata.event_timestamp.seconds < $e2…` | `correlate()` (newer versions) | — | CRE rule with sequence tests |

## 3. Worked example: Office application spawns encoded PowerShell (last 24 h, count by host)

Intent: parent ∈ {winword, excel, powerpnt, outlook}; child ∈ {powershell, pwsh}; command line contains an
`-EncodedCommand` prefix (`-e`, `-ec`, `-en…`), CI. ATT&CK T1059.001, T1566.001.
Regex note: engines without `\s`/`\w` support (Lucene-based ES|QL `RLIKE`, EQL) use explicit classes and
are anchored, so they need leading/trailing `.*`.

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| where FileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/]e(c|n\w*)?\s"
| summarize n=count(), sample=take_any(ProcessCommandLine) by DeviceName, InitiatingProcessFileName
```

**SPL (Sysmon)**
```spl
index=<sysmon_index> EventCode=1 earliest=-24h
  (ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\powerpnt.exe" OR ParentImage="*\\outlook.exe")
  (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s[-/]e(c|n\w*)?\s"
| stats count AS n first(CommandLine) AS sample BY host ParentImage
```

**ES|QL (Elastic Defend)**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 24 hours AND event.type == "start"
  AND TO_LOWER(process.parent.name) IN ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
  AND TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe")
  AND TO_LOWER(process.command_line) RLIKE ".*[ ][-/]e(c|n[a-z]*)?[ ].*"
| STATS n = COUNT(*), sample = VALUES(process.command_line) BY host.name, process.parent.name
```

**EQL (Elastic; no aggregation, count in UI)**
```eql
process where event.type == "start" and
  process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe") and
  process.name : ("powershell.exe", "pwsh.exe") and
  process.command_line regex~ ".*[ ][-/]e(c|n[a-z]*)?[ ].*"
```

**Kibana KQL / Lucene (reduced fidelity: wildcard instead of regex)**
```
process.parent.name:(winword.exe or excel.exe or powerpnt.exe or outlook.exe) and
process.name:(powershell.exe or pwsh.exe) and process.command_line:(*-enc* or *-ec* or *-e\ *)
```

**YARA-L 2.0 (Google SecOps)**
```yaral
rule office_spawns_encoded_powershell {
  meta:
    description = "Office app spawns PowerShell with EncodedCommand"
    mitre_attack_technique = "T1059.001"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    re.regex($e.principal.process.file.full_path, `(?i)\\(winword|excel|powerpnt|outlook)\.exe$`)
    re.regex($e.target.process.file.full_path, `(?i)\\(powershell|pwsh)\.exe$`)
    re.regex($e.target.process.command_line, `(?i)\s[-/]e(c|n\w*)?\s`)
    $host = $e.principal.hostname
  match:
    $host over 24h
  outcome:
    $n = count($e.metadata.id)
  condition:
    $e
}
```

**LogScale CQL (Falcon)**
```cql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| ImageFileName=/\\(powershell|pwsh)\.exe$/i
| CommandLine=/\s[-\/]e(c|n\w*)?\s/i
| groupBy([aid, ComputerName, ParentBaseFileName], function=[count(as=n), collect([CommandLine], limit=5)])
```
(`ComputerName` may require a join with `aid_master`; group by `aid` otherwise.)

**SentinelOne PowerQuery (verify operator names on your console version)**
```
event.type = "Process Creation"
  and src.process.name in:anycase ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
  and tgt.process.name in:anycase ("powershell.exe","pwsh.exe")
  and tgt.process.cmdline matches "(?i)\\s[-/]e(c|n\\w*)?\\s"
| group n = count() by endpoint.name, src.process.name
```

**QRadar AQL (custom property names vary by DSM)**
```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, "Parent Process Name", COUNT(*) AS n
FROM events
WHERE LOWER("Parent Process Name") IN ('winword.exe','excel.exe','powerpnt.exe','outlook.exe')
  AND LOWER("Process Name") IN ('powershell.exe','pwsh.exe')
  AND "Process CommandLine" IMATCHES '.*\s[-/]e(c|n\w*)?\s.*'
GROUP BY logsourceid, "Parent Process Name"
LAST 24 HOURS
```

**osquery (point-in-time: running processes only; use `process_events` for history where enabled)**
```sql
SELECT p.pid, p.name, p.cmdline, pp.name AS parent
FROM processes p JOIN processes pp ON p.parent = pp.pid
WHERE lower(p.name) IN ('powershell.exe','pwsh.exe')
  AND lower(pp.name) IN ('winword.exe','excel.exe','powerpnt.exe','outlook.exe')
  AND regex_match(lower(p.cmdline), '\s[-/]e(c|n\w*)?\s', 0) IS NOT NULL;
```

**Sigma (pivot)**
```yaml
title: Office Application Spawns Encoded PowerShell
status: experimental
logsource: {product: windows, category: process_creation}
detection:
  parent:
    ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe', '\outlook.exe']
  child:
    Image|endswith: ['\powershell.exe', '\pwsh.exe']
  encoded:
    CommandLine|re|i: '\s[-/]e(c|n\w*)?\s'
  condition: parent and child and encoded
falsepositives: [Office add-ins or macros deployed by IT that launch PowerShell (verify signer and script)]
level: high
tags: [attack.execution, attack.t1059.001, attack.initial-access, attack.t1566.001]
```

Validation for this example: count parity on the same 24 h; positive control = run
`powershell.exe -ec <base64 of "Write-Output test">` from a macro-enabled test document on a lab host;
negative control = `powershell.exe -ExecutionPolicy Bypass -File x.ps1` from Word (must **not** match:
`-ex` is not an EncodedCommand prefix).

## 4. Dialect-specific gotchas (quick list)

- **KQL:** `has` needs whole terms of ≥ 3 chars; `contains` on huge tables is slow; `join` default is
  `innerunique`; `in~` is CI, `in` is CS; `take` is not ordered.
- **SPL:** search-time field extraction may differ per sourcetype; `where` uses `==`-like `=` and is CS;
  quote field names with spaces using single quotes in `eval`/`where`; `tstats` only sees indexed or
  accelerated fields; subsearches limited to 10k results / 60 s by default.
- **ES|QL:** default `LIMIT 1000`; keyword vs text field types (`RLIKE` on text fields behaves differently);
  multi-value fields: predicates on MV fields return null with a warning (row dropped); no
  arbitrary `JOIN`.
- **EQL:** `==` CS, `:` CI and wildcard-capable; `sequence` needs `by` keys and `maxspan`; results capped by `size`.
- **YARA-L:** every event variable must be joined to another through a placeholder or the rule won't compile
  as multi-event; `match` window ≤ 48 h; reference lists for IOC sets.
- **LogScale CQL:** field matches are CS unless `/…/i`; unanchored regex; `groupBy` default limit 20,000 groups.
- **S1QL / PowerQuery:** v1 (Deep Visibility legacy) used names like `TgtProcName`, `SrcProcCmdLine`,
  `ContainsCIS`; v2 uses dot-notation (`tgt.process.name`). Don't mix them.
- **AQL:** property names with spaces must be double-quoted; string literals single-quoted; `MATCHES`
  is a full match; flows vs events are separate tables (`FROM flows`).
- **osquery:** state tables are a snapshot; scheduled queries in differential mode report added/removed rows;
  `LIKE` is CI for ASCII only.
