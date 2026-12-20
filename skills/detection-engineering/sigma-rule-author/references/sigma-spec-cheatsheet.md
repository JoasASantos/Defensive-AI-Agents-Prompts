# Sigma Spec Cheat Sheet and Lint Checklist

Condensed from the Sigma specification (v2). When in doubt, the spec wins:
https://github.com/SigmaHQ/sigma-specification

## Rule skeleton

```yaml
title: Short Description Of What Is Detected           # required, <= 100 chars recommended
id: 00000000-0000-4000-8000-000000000000               # UUIDv4, unique, never reused
related:                                               # optional
  - id: <uuid>
    type: derived        # derived | obsolete | merged | renamed | similar
status: experimental     # stable | test | experimental | deprecated | unsupported
description: |
  What the rule detects and why it matters. One to three sentences.
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: Team Name (or person)
date: 2026-12-20         # YYYY-MM-DD
modified: 2026-12-20     # set on every logic change
tags:
  - attack.credential_access
  - attack.t1003.001
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'minidump'
  filter_main_null:
    CommandLine: null
  condition: all of selection_* and not 1 of filter_main_*
fields:                  # optional, helps triage output
  - CommandLine
  - ParentImage
falsepositives:
  - Specific legitimate scenario
level: high              # informational | low | medium | high | critical
```

## Detection semantics
- A **map** (key: value pairs) = AND of its fields.
- A **list** of values under one field = OR of the values.
- A **list of maps** = OR of the maps.
- `|all` turns a value list into AND.
- Strings are **case-insensitive** by default; `|cased` forces case-sensitive.
- `*` and `?` are wildcards in plain values; escape with `\*`. Backslash itself: `\\` only before wildcards;
  `'\rundll32.exe'` in single quotes is fine.
- `null` value = field is empty/missing (backend-dependent). Use `|exists: true|false` for presence.

## Condition syntax
`and`, `or`, `not`, parentheses, `1 of selection_*`, `all of selection_*`, `1 of them`, `all of them`.
Avoid `all of them` when filters exist (filters would be ANDed positively).

## Value modifiers (most used)
| Modifier | Meaning | Note |
|---|---|---|
| `contains` | substring | Leading-wildcard cost on many backends |
| `startswith` / `endswith` | prefix / suffix | Preferred for paths |
| `all` | all listed values must match | |
| `re` | regex (PCRE subset) | Sub-modifiers `i`, `m`, `s`; avoid unless needed |
| `cidr` | IP in CIDR | IPv4/IPv6 |
| `windash` | expands `-` into `-`, `/`, `–`, `—`, `―` | Use for Windows CLI flags |
| `base64` / `base64offset` | match base64-encoded forms of the value | `base64offset` covers 3 alignments |
| `utf16le` / `utf16be` / `wide` / `utf16` | encoding before base64 | Chain: `|wide|base64offset|contains` for PowerShell `-enc` |
| `fieldref` | compare field to another field | Backend support varies |
| `exists` | field presence | |
| `cased` | case-sensitive | |
| `gt`, `gte`, `lt`, `lte` | numeric compare | |

## Logsource taxonomy (common)
| product | category / service | Typical source |
|---|---|---|
| windows | process_creation | Sysmon 1, Security 4688, EDR process events |
| windows | image_load | Sysmon 7 |
| windows | network_connection | Sysmon 3 |
| windows | file_event | Sysmon 11 |
| windows | registry_set / registry_event | Sysmon 13 / 12-14 |
| windows | process_access | Sysmon 10 |
| windows | ps_script | PowerShell 4104 |
| windows | service: security | Security log (4624, 4625, 4662, 4769...) |
| linux | process_creation | auditd execve, EDR |
| linux | service: auditd | auditd raw |
| aws | service: cloudtrail | CloudTrail |
| azure | service: signinlogs / auditlogs / activitylogs | Entra ID / Azure |
| gcp | service: gcp.audit | Cloud Audit Logs |
| okta | service: okta | System Log |
| (none) | proxy / firewall / dns / webserver | Network devices |

## Common generic field names
Process: `Image`, `OriginalFileName`, `CommandLine`, `CurrentDirectory`, `ParentImage`, `ParentCommandLine`,
`User`, `IntegrityLevel`, `Hashes`, `Product`, `Company`, `Description`.
File: `TargetFilename`. Registry: `TargetObject`, `Details`, `EventType`.
Network: `DestinationIp`, `DestinationPort`, `DestinationHostname`, `Initiated`.
Process access: `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace`.
Image load: `ImageLoaded`, `Signed`, `Signature`.
Cloud fields follow the source's native names (`eventName`, `eventSource`, `userIdentity.arn`, ...).

## Lint checklist (run before every PR)

Structure
- [ ] `title`, `id`, `status`, `description`, `references`, `author`, `date`, `tags`, `logsource`,
      `detection`, `falsepositives`, `level` all present
- [ ] `id` is a fresh UUIDv4 and unique in the repo (`grep -r <id> rules/`)
- [ ] `date`/`modified` are `YYYY-MM-DD`; `modified` bumped on logic changes
- [ ] YAML parses; 4-space or 2-space indentation consistent; no tabs
- [ ] File name matches convention (`proc_creation_win_<short>.yml`)

Mapping
- [ ] Tags lowercase: `attack.<tactic_snake_case>` + `attack.tNNNN(.NNN)`
- [ ] Technique IDs verified on attack.mitre.org; sub-technique used when known
- [ ] Tactic tag consistent with the technique

Logic
- [ ] Logsource uses generic `category` where possible
- [ ] Every selection built on attacker-invariant attributes
- [ ] Renamed-binary resistance: `Image|endswith` OR `OriginalFileName`
- [ ] CLI flags use `|windash` where Windows parses `/` and `-`
- [ ] No `contains` where `endswith`/`startswith` suffices; no unanchored `re`
- [ ] Filters split into `filter_main_*` / `filter_optional_*`; none in user-writable paths only
- [ ] Condition doesn't use `all of them` with filters
- [ ] No field the attacker fully controls used as the *only* filter criterion

Quality
- [ ] `falsepositives` lists concrete scenarios
- [ ] `level` matches calibration table and measured volume
- [ ] `status: experimental` for new rules
- [ ] `sigma check` passes (pySigma validators), conversion succeeds for every target backend
- [ ] TP and benign fixtures exist and produce expected results
- [ ] Runbook / triage guidance linked (or in `description`)
