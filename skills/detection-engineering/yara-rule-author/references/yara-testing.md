# YARA Testing and Deployment

## Goodware corpus
Build once, reuse for every rule:
- Clean OS installs (Windows 10/11 and Server `C:\Windows`, `C:\Program Files*` from a fresh image;
  common Linux distro `/usr`), mounted read-only.
- Top installers and portable tools your users run (browsers, Office, Zoom/Teams, 7-Zip, Notepad++, Python,
  Node, Java, Git, PuTTY, Sysinternals, admin tools).
- Your internal software repository and golden images (FPs here hurt the most).
- Security products' own files (AV/EDR signature databases contain malware strings).
- Target ≥ 10k PE files plus scripts/office docs if the rule targets them.

Public goodware datasets and hash sets (e.g., NSRL) help with breadth; respect their licenses.

## Commands

```bash
# Compile / lint
yarac rule.yar /dev/null                  # YARA 4.x
yr check rule.yar                         # YARA-X
yr fmt rule.yar                           # format (YARA-X)

# Recall on samples (expect all to match)
yara -s -r rule.yar samples/              # -s prints matching strings and offsets
yr scan --print-strings rule.yar samples/

# Goodware FP test (expect no output)
yara -r -p 8 rule.yar /mnt/goodware/ | tee fp_hits.txt
wc -l fp_hits.txt

# Which string caused a FP?
yara -s rule.yar /mnt/goodware/path/to/hit.dll

# Performance: time a large mixed set, watch for "slowing down scanning" warnings
time yara -r -p 8 rule.yar /mnt/mixed/ > /dev/null

# Memory scan of one process (Linux/Windows, needs privileges)
yara -s rule.yar <pid>
```

Record in the PR: sample count matched (N/M), goodware file count and hits, scan time, warnings, engine versions.

## Regression set
Keep `tests/<rule_name>/` with:
- `samples.sha256` (hashes only; samples stored in the malware repo, not git),
- `expected_matches.txt` and `goodware_baseline.txt` (expected 0),
- CI job that compiles with both engines and runs on the sample + goodware mounts.

## Endpoint hunt deployment (via `edr.collect_artifacts` / live response)
1. **Scope**: start with targeted paths: `%TEMP%`, `%APPDATA%`, `%PUBLIC%`, `C:\ProgramData\`,
   `C:\Users\*\Downloads\`, web roots (`inetpub\wwwroot`, `/var/www`), `/tmp`, `/dev/shm`. Full-disk only on
   suspect hosts.
2. **Throttle**: limit threads (`-p 2`), set low process priority, exclude huge files (`--max-filesize` /
   rule-level `filesize`), avoid peak hours on servers.
3. **Pilot** on 10–20 hosts, check runtime and CPU, then widen.
4. **Hits** → collect the file with hash, path, owner, timestamps; confirm (prevalence, signer, analysis).
   Never auto-quarantine on a YARA hit alone; quarantine is tier C.
5. **Memory hunts**: target suspicious process names/parents first (rundll32, regsvr32, dllhost, svchost
   without service args, unsigned processes with network connections); skip security product PIDs.
