# Detection Review Checklist

Score each dimension 0 (blocking), 1 (needs improvement), 2 (good). Total /18.

## 1. Logic correctness
- [ ] Logic matches the stated intent and title
- [ ] Operator semantics correct for the language (see pitfalls below)
- [ ] Boolean precedence explicit (parentheses)
- [ ] Time logic: lookback ≥ schedule interval + ingestion delay; thresholds bucketed by explicit window
- [ ] Correlation/join keys are the right entity and type (e.g., ProcessGuid not PID alone: PIDs are reused)
- [ ] Null/missing field behavior understood (`!=` excludes nulls in many languages)
- [ ] Event codes compared with correct type (string vs int)

## 2. Data dependency
- [ ] Every field exists in the target schema and is populated (> 95 % of relevant events)
- [ ] Required sensor/audit configuration named (e.g., process command-line auditing, Sysmon config, cloud data events)
- [ ] Rule tolerates known parser variants (e.g., EDR vs Sysmon process events)
- [ ] Never-fired rule: data presence verified before declaring logic fine

## 3. Evasion resilience (see `evasion-matrix.md`)
- [ ] Renamed binary (uses PE metadata/original filename, signer, or hash-independent behavior)
- [ ] Case-insensitive where the OS is
- [ ] Flag variants (`-`/`/`/dash variants, abbreviations)
- [ ] Insertion characters (`^`, `"`, backtick, env vars)
- [ ] Alternate binaries/APIs for the same technique considered (documented as out of scope if not covered)
- [ ] Path variants (8.3 short names, UNC, `\\?\`, relative paths, forward slashes)

## 4. False-positive risk
- [ ] Known benign producers listed and handled
- [ ] Exclusions are narrow and not attacker-controllable
- [ ] `contains`-style matches on short or common tokens avoided
- [ ] Measured volume (or plausible estimate) fits the severity

## 5. Performance
- [ ] No leading wildcards / unanchored regex on high-volume fields where avoidable
- [ ] Filters on indexed/partition fields first (time, table, event code) before expensive operations
- [ ] Joins pre-filtered on both sides; no `union *` / `index=*` in scheduled rules
- [ ] Schedule/lookback proportionate (not 5-min schedule over 14 days)

## 6. Severity and alert hygiene
- [ ] Severity calibrated to precision × impact
- [ ] Suppression/throttle keyed on entity (host+rule, user+rule) with sane window
- [ ] Entity mapping for SOAR (host, user, process, hash, IP, URL)
- [ ] Alert title/description render useful dynamic fields

## 7. ATT&CK mapping
- [ ] Technique/sub-technique correct and current (not revoked/deprecated)
- [ ] Not over-tagged; tactic consistent

## 8. Documentation and runbook
- [ ] Description: what and why
- [ ] False positives listed concretely
- [ ] Triage steps: what to check first, what makes it TP, escalation path
- [ ] Owner, version, references, change log

## 9. Test coverage
- [ ] TP fixture per logical branch
- [ ] Benign near-miss fixtures
- [ ] FP measurement over ≥ 14 days with results recorded
- [ ] Emulation evidence for high/critical rules
- [ ] CI lint/convert/compile passes

## Language pitfalls

| Language | Pitfall |
|---|---|
| KQL | `==` is case-sensitive, `=~` is not; `has` matches whole terms (fast) while `contains` matches substrings (slow); `has "-enc"` does not match `-EncodedCommand` (term `encodedcommand` ≠ `enc`), so use `has_any` with each spelling, `contains`, or `matches regex`; `has_cs`/`contains_cs` are case-sensitive variants; `in` is case-sensitive, `in~` is not; `!contains` includes rows where the field is empty |
| SPL | `search` precedence: `OR` binds tighter than `AND`; field values in `search` are case-insensitive but field names are case-sensitive; `where` comparisons are case-sensitive; wildcards in `where` need `like()`; `NOT field=x` also matches events missing the field, `field!=x` does not |
| Sigma | Default case-insensitive; `|contains|all` vs list OR; `all of them` includes filters; modifiers unsupported by some backends; field mapping depends on pipeline |
| ES|QL / EQL | EQL `:` is case-insensitive equality, `==` case-sensitive; ES|QL `LIKE`/`RLIKE` are case-sensitive (wrap with `TO_LOWER`); `keyword` vs `text` field types; EQL `sequence` needs `by` entity and `maxspan` |
| Lucene/KQL (Kibana) | Analyzed `text` fields tokenize paths: use `.keyword` or `wildcard` fields; leading wildcards may be disabled |
| YARA-L | `match` window and `outcome` aggregation; event variable joins must share placeholder |
| AQL | Case sensitivity of `ILIKE` vs `LIKE`; custom property extraction must exist |
| YARA | Short atoms, unbounded regex, missing header gate (see `yara-rule-author`) |

## Review template

```markdown
## Review: <rule name> (<rule id>) — <VERDICT>

**BLUF:** <2–3 sentences>

| Dimension | Score | Note |
|---|---|---|
| Logic | x/2 | |
| Data dependency | x/2 | |
| Evasion | x/2 | |
| False positives | x/2 | |
| Performance | x/2 | |
| Severity/alerting | x/2 | |
| ATT&CK mapping | x/2 | |
| Documentation | x/2 | |
| Tests | x/2 | |
| **Total** | **x/18** | |

### Findings
| ID | Severity | Dimension | Location | Problem | Fix |
|---|---|---|---|---|---|

### Evasion probes
| Input | Original matches? | Suggested matches? |
|---|---|---|

### Suggested diff
(diff block)

### Data checks
(queries run, window, results — or "unverified")

### Questions for the author
```
