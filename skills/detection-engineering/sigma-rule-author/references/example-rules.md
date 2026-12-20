# Example Sigma Rules (annotated)

These examples show the conventions in practice. They are starting points: validate field mappings,
measure FP volume in your environment and adjust filters before deploying. IDs below were generated for
this document; generate new ones if you fork a rule (and add `related: derived`).

---

## 1. LSASS memory dump via comsvcs.dll MiniDump (process_creation)

```yaml
title: LSASS Memory Dump Via Comsvcs.dll MiniDump
id: 3a6e0cb2-cb5d-4122-b857-f087e71c63ac
status: experimental
description: |
  Detects rundll32 invoking the MiniDump export of comsvcs.dll, a living-off-the-land technique used to
  dump process memory (usually lsass.exe) for credential theft. Legitimate use outside debugging is rare.
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://lolbas-project.github.io/lolbas/Libraries/comsvcs/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.credential_access
  - attack.t1003.001
  - attack.defense_evasion
  - attack.t1218.011
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_dll:
    CommandLine|contains: 'comsvcs'
  selection_export:
    # Export can be called by name or ordinal (#24); attackers also obfuscate with casing (case-insensitive by default)
    CommandLine|contains:
      - 'minidump'
      - '#24'
      - '#+24'
      - '#-4294967272'
  condition: all of selection_*
fields:
  - CommandLine
  - ParentImage
  - User
falsepositives:
  - Manual troubleshooting by administrators capturing a process dump (rare; confirm with change ticket)
level: high
```

Design notes:
- `OriginalFileName` catches a renamed rundll32 copy. A fully custom dumper that calls `MiniDumpWriteDump`
  directly is NOT covered: pair with a `process_access` rule on `TargetImage|endswith: '\lsass.exe'`.
- Ordinal variants cover a documented obfuscation of export-by-ordinal; extend if new variants are reported.

Test fixtures:

```json
// tp_01.json  (must match)
{"Image":"C:\\Windows\\System32\\rundll32.exe","OriginalFileName":"RUNDLL32.EXE",
 "CommandLine":"rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\out.dmp full",
 "ParentImage":"C:\\Windows\\System32\\cmd.exe","User":"CORP\\user01"}
// tp_02.json  (renamed binary + ordinal, must match)
{"Image":"C:\\Users\\Public\\r.exe","OriginalFileName":"RUNDLL32.EXE",
 "CommandLine":"r.exe comsvcs.dll #24 624 C:\\Users\\Public\\a.bin full"}
// benign_01.json  (rundll32 with a different export of a different DLL, must NOT match)
{"Image":"C:\\Windows\\System32\\rundll32.exe","OriginalFileName":"RUNDLL32.EXE",
 "CommandLine":"rundll32.exe shell32.dll,Control_RunDLL desk.cpl"}
```

---

## 2. Office application spawning a script interpreter or LOLBin (process_creation)

```yaml
title: Office Application Spawning Script Interpreter Or LOLBin
id: 4d5db5e9-d87e-4848-a50f-0646c6eaa07b
status: experimental
description: |
  Detects Microsoft Office applications starting command interpreters, script hosts or common
  proxy-execution binaries, typical of macro, OLE or exploit-based initial access.
references:
  - https://attack.mitre.org/techniques/T1566/001/
  - https://attack.mitre.org/techniques/T1204/002/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.initial_access
  - attack.t1566.001
  - attack.execution
  - attack.t1204.002
  - attack.t1059
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
      - '\outlook.exe'
      - '\msaccess.exe'
      - '\mspub.exe'
      - '\onenote.exe'
  selection_child:
    - Image|endswith:
        - '\cmd.exe'
        - '\powershell.exe'
        - '\pwsh.exe'
        - '\wscript.exe'
        - '\cscript.exe'
        - '\mshta.exe'
        - '\rundll32.exe'
        - '\regsvr32.exe'
        - '\certutil.exe'
        - '\bitsadmin.exe'
        - '\msiexec.exe'
    - OriginalFileName:
        - 'Cmd.Exe'
        - 'PowerShell.EXE'
        - 'pwsh.dll'
        - 'wscript.exe'
        - 'cscript.exe'
        - 'MSHTA.EXE'
        - 'RUNDLL32.EXE'
        - 'REGSVR32.EXE'
        - 'CertUtil.exe'
  filter_optional_addin:
    # Example org-specific: a signed internal add-in that launches a helper from Program Files only
    Image|startswith: 'C:\Program Files\ContosoAddin\'
  condition: all of selection_* and not 1 of filter_optional_*
fields:
  - ParentImage
  - Image
  - CommandLine
  - ParentCommandLine
falsepositives:
  - Legacy business macros calling cmd.exe for printing or file operations (document the macro and filter by exact CommandLine)
  - Office add-ins that shell out (filter by installed path under Program Files)
level: high
```

Design notes:
- OriginalFileName values follow PE metadata casing as typically observed; matching is case-insensitive anyway.
- Expect noise from legacy macros in finance; measure 30 days and filter by exact `ParentCommandLine` +
  `CommandLine`, never by user.
- Does not cover Office spawning a dropped EXE from `%TEMP%`: write a companion rule on
  `ParentImage` Office + `Image|contains: '\AppData\Local\Temp\'`.

Fixtures:

```json
// tp_01.json
{"ParentImage":"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
 "Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","OriginalFileName":"PowerShell.EXE",
 "CommandLine":"powershell -nop -w hidden -enc SQBFAFgA..."}
// benign_01.json (Office spawning its own updater, must NOT match)
{"ParentImage":"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
 "Image":"C:\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe"}
// benign_02.json (filtered add-in helper, must NOT match)
{"ParentImage":"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
 "Image":"C:\\Program Files\\ContosoAddin\\cmd.exe","OriginalFileName":"Cmd.Exe"}
```

---

## 3. AWS CloudTrail logging stopped or deleted (cloud)

```yaml
title: AWS CloudTrail Logging Disabled Or Deleted
id: f9b53709-84a6-4ecd-862e-2da8815436d0
status: experimental
description: |
  Detects API calls that stop, delete or weaken a CloudTrail trail, a common defense-evasion step after
  gaining access to an AWS account.
references:
  - https://attack.mitre.org/techniques/T1562/008/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.defense_evasion
  - attack.t1562.008
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_source:
    eventSource: 'cloudtrail.amazonaws.com'
  selection_event:
    eventName:
      - 'StopLogging'
      - 'DeleteTrail'
      - 'UpdateTrail'
      - 'PutEventSelectors'
  filter_main_failed:
    errorCode|exists: true
  condition: all of selection_* and not 1 of filter_main_*
fields:
  - userIdentity.arn
  - sourceIPAddress
  - userAgent
  - requestParameters.name
falsepositives:
  - Infrastructure-as-code pipelines updating trail configuration (UpdateTrail/PutEventSelectors) from a known deployment role
  - Account decommissioning
level: high
```

Design notes:
- `UpdateTrail` and `PutEventSelectors` are noisier than `StopLogging`/`DeleteTrail`. If your IaC role
  changes trails routinely, split into two rules: StopLogging/DeleteTrail at `high` (no filter), the rest at
  `medium` with `filter_optional_iac: userIdentity.arn|endswith: ':assumed-role/<deploy-role>/<session>'`.
- Failed calls (`errorCode` present, e.g., `AccessDenied`) are filtered here but are themselves a useful
  low-severity signal of an attacker probing permissions; consider a separate rule.
- `filter_main_failed` relies on `|exists`; confirm your backend supports it, otherwise use `errorCode: null`
  as a selection.

Fixtures:

```json
// tp_01.json
{"eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging",
 "userIdentity":{"arn":"arn:aws:iam::111122223333:user/user01"},"sourceIPAddress":"203.0.113.7",
 "requestParameters":{"name":"org-trail"}}
// benign_01.json (denied attempt, must NOT match this rule)
{"eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","errorCode":"AccessDenied"}
// benign_02.json (read-only describe, must NOT match)
{"eventSource":"cloudtrail.amazonaws.com","eventName":"DescribeTrails"}
```
