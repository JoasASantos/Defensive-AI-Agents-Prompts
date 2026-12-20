# Evasion Matrix for Detection Review

Use these as **test strings** against the rule logic (offline fixtures or lab emulation). They describe how
detection logic is commonly bypassed; they are not instructions to run anything on production hosts.

## Process / command line (Windows)

| Technique | Example input | Rule weakness exposed | Hardened pattern |
|---|---|---|---|
| Renamed binary (T1036.003) | `C:\Users\Public\svc.exe` with PE OriginalFileName `PowerShell.EXE` | Matching on image name only | `OriginalFileName`/PE metadata, or behavior-based fields |
| Case variation | `PoWeRsHeLl.ExE -EnC ...` | Case-sensitive operators | Case-insensitive comparisons |
| Flag prefix variants | `/enc`, `-e`, `-en`, `-ec`, `–enc` (en dash), `—enc` (em dash) | Literal `-enc` | Sigma `|windash`; regex `[-/\u2013\u2014\u2015]e(c|nc?|ncodedcommand)?\b`-style patterns (validate per engine) |
| Parameter abbreviation | PowerShell accepts any unambiguous prefix: `-EncodedC`, `-NoP`, `-W Hidden`, `-ExecutionP Bypass` | Full-word match | Match minimal unique prefixes |
| Caret/quote insertion (cmd) | `c^m^d /c who^ami`, `"pow"er"shell"` | Substring match on raw command line | Detect insertion chars themselves (`^` density, odd quote counts), match on process image not CLI |
| Environment variable substitution | `%COMSPEC% /c ...`, `%SystemRoot%\System32\...`, `cmd /c "set x=pow&& call %x%ershell"` | CLI literal match | Rely on resulting child process image, not parent CLI |
| Backtick/char insertion (PowerShell) | ``I`E`X``, `('Ne'+'w-Obj'+'ect')`, `[char]73+[char]69+[char]88` | String match in script | ScriptBlock logging (4104) sees de-obfuscated block; detect obfuscation density |
| Encoding | `-enc <base64 UTF-16LE>`, `FromBase64String`, gzip+base64 | Plaintext keyword match | Sigma `|wide|base64offset|contains` for key strings; detect the encoding itself |
| Path variants | 8.3 names `C:\PROGRA~1\`, `\\?\C:\`, `C:/Windows/`, `.\..\`, UNC `\\127.0.0.1\c$\` | `startswith 'C:\Program Files\'` filters | Normalize or match on `endswith` of image name + signer |
| Alternate binary for same technique | `rundll32` vs `regsvr32` vs `msiexec` vs `odbcconf`; `certutil` vs `bitsadmin` vs `curl.exe` | Single-binary rule | Group by technique; document uncovered alternates |
| Parent PID spoofing | Process created with spoofed parent (e.g., `explorer.exe`) | Parent-based logic | Use creator/“real parent” fields when the sensor provides them; corroborate with other telemetry |
| Argument order / extra args | `rundll32 x.dll,#1 junk` / benign token appended to trigger filter | Exact match / substring exclusions | `contains|all`, avoid CLI-substring exclusions |
| Execution from copies / alternate data streams | `type a.exe > b.txt:a.exe` then run via `wmic`/`forfiles` | Path-based rule | Detect ADS execution patterns (`:` in image path) |
| Living-off-the-land wrappers | `forfiles /c`, `pcalua -a`, `conhost --headless`, `explorer.exe /root,` | Parent = `cmd.exe` assumption | Include known proxy parents or detect on child behavior |

## Linux / macOS

| Technique | Example | Hardened pattern |
|---|---|---|
| Binary copy/rename | `cp /bin/bash /tmp/.x; /tmp/.x -c ...` | Match on exe inode/hash or behavior, not name |
| Interpreter indirection | `python3 -c 'import os;os.system(...)'`, `perl -e`, `awk 'BEGIN{system(...)}'` | Cover interpreters with `-c`/`-e` executing shells |
| Encoding | `echo <b64> \| base64 -d \| sh` | Detect decode-pipe-to-shell pattern |
| Path tricks | `/usr/bin/../bin/curl`, `//bin//sh` | Normalize path or `endswith` name |
| Quote/escape insertion | `c''url`, `c\url`, `$'\x63url'` | Match on executed image (execve), not shell history |

## Cloud / identity

| Technique | Example | Hardened pattern |
|---|---|---|
| Alternate API for same effect | `StopLogging` vs `DeleteTrail` vs `PutEventSelectors` (exclude all) vs `UpdateTrail` to other bucket | Cover the API family |
| Region hopping | Act in a region you don't monitor | Rules must be region-agnostic; ensure multi-region trails |
| Alternate principal type | Same action via assumed role / federated session vs IAM user | Don't key only on `userIdentity.type == IAMUser` |
| User-agent manipulation | Console-looking UA from scripts | Never rely on UA as an exclusion |
| Case in event names (where case-insensitive) | Usually not applicable: API names are exact; check the field's analyzer | |

## Network / web

| Technique | Example | Hardened pattern |
|---|---|---|
| URL encoding / double encoding | `%2e%2e%2f`, `%252e` | Normalize/decode before matching |
| Case/whitespace in HTTP | `UNION/**/SELECT`, mixed case | Case-insensitive, comment-stripping normalization |
| Domain fronting/CDN | Benign SNI, malicious Host header | Compare SNI vs Host where visible |
| Port change | C2 on 443 vs 8443 | Don't anchor on port alone |

## Probe procedure
1. Pick the 3–5 rows relevant to the rule's technique.
2. Write each probe as a fixture event (same schema as the rule's data).
3. Evaluate original vs suggested rule; record matches in the review's "Evasion probes" table.
4. Optionally query production for the variant (`queries.md` §2): if present, it's either an evasion in use
   or an FP source the rule must account for.
