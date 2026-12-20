# Evidence handling templates

Use as Markdown in the case system or print. All times **UTC, ISO 8601**. Corrections: never overwrite; add a
new dated, signed line referencing the corrected line. Adapt fields to your organization's legal requirements
(Legal/counsel should approve the final form).

---

## 1. Chain-of-custody form (one per evidence item)

```
CHAIN OF CUSTODY — EVIDENCE ITEM
Case ID:               ____________________   Evidence ID: <CASE>-E<nnn>
Legal context:         [ ] internal  [ ] HR  [ ] litigation possible  [ ] law enforcement  [ ] regulator
Authorized by:         name ________ role ________ date/time (UTC) ________ reference ________

ITEM DESCRIPTION
Type:                  [ ] memory image [ ] disk image [ ] triage package [ ] log export [ ] cloud snapshot
                       [ ] mailbox/SaaS export [ ] physical device [ ] mobile [ ] other: ______
Description:           ______________________________________________
Source system:         hostname ________ IP ________ asset tag ________ owner/custodian ________
Physical identifiers:  make ________ model ________ serial ________ capacity ________
Cloud identifiers:     provider ____ account/subscription/project ____ region ____ resource ID ____
                       snapshot/export ID ____

ACQUISITION
Acquired by:           name ________ organization ________
Date/time start (UTC): ________   end (UTC): ________   location: ________
Method:                [ ] live [ ] dead (powered off) [ ] remote agent [ ] provider snapshot [ ] export
Tool + version:        ________  tool SHA-256: ________
Write blocker:         [ ] hardware model/serial ________ [ ] software (describe) ________ [ ] N/A (live/remote)
Collector clock offset vs NTP: ______ s
Output file(s):        ________   format: [ ] E01 [ ] raw [ ] AFF4 [ ] zip [ ] vhd/vmdk [ ] other
SHA-256:               ________________________________________________________________
Additional hash (opt): MD5/SHA-1 ________ (only if required downstream)
Size (bytes):          ________
Live footprint on source: ______________________________________________
Seal / bag number:     ________   Photos: ________ (file names + hashes)

CUSTODY LOG
| # | Date/time (UTC) | Released by (name, sign) | Received by (name, sign) | Purpose | Seal intact? | Hash verified? (Y/N, value matches) | Location after transfer |
|---|---|---|---|---|---|---|---|
| 1 |  |  |  | Initial storage |  |  |  |

STORAGE
Master copy location:  ________ (access-controlled, logged, encrypted)
Working copy location: ________  verified equal to master on ________ by ________

DISPOSITION
Legal hold:            [ ] active since ____ approved by ____  [ ] released on ____ by ____
Final disposition:     [ ] returned [ ] destroyed (method ____) [ ] retained until ____
Approved by (named):   ________ justification: ________ date/time: ________
```

## 2. Evidence label (affix to media / bag / record in object metadata)

```
CASE: <CASE>   EVIDENCE: <CASE>-E<nnn>
DESC: <short description>          SRC: <host / resource / serial>
ACQ: <YYYY-MM-DDTHH:MMZ> BY: <initials>   SHA-256 (first/last 8): <xxxxxxxx…yyyyyyyy>
SEAL: <number>      CONTAINS MALWARE: [Y/N/UNKNOWN]
```
Cloud objects: put the same values in tags/labels (`case`, `evidence_id`, `sha256`, `forensic-hold`).

## 3. Evidence register (case-level index)

| Evidence ID | Type | Description | Source | Acquired (UTC) | By | Tool+version | SHA-256 | Size | Master location | Working copy | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|

Status values: `acquired`, `verified`, `in_analysis`, `on_hold`, `released`, `disposed`.

## 4. Processing log (every operation on evidence)

| # | Date/time (UTC) | Analyst | Evidence ID / input file | Input SHA-256 | Tool + version | Exact command / action | Output file | Output SHA-256 | Notes |
|---|---|---|---|---|---|---|---|---|---|

Rules: copy-paste the exact command; note the working-copy path; record failures and re-runs too.

## 5. Live-response footprint record (per suspect host)

| Time (UTC) | Action on host | Files written (path, size) | Processes started | Network connections made | Reason |
|---|---|---|---|---|---|

## 6. Legal hold / preservation request

```
To:        <Legal / Records / IT owners of the systems>
From:      <IR lead>             Case: <CASE>      Date (UTC): <…>
Subject:   Preservation request — do not delete, modify, reimage or rotate

Scope (custodians / systems / data sources):
  - Mailbox and OneDrive/Drive of: <custodians>
  - Hosts: <list> (no reimage, no wipe, keep powered/isolated per IR guidance)
  - Logs: <SIEM indexes / EDR tenants / cloud trails / proxy / VPN> for <date range>
  - Backups: <systems> — suspend rotation for the period <…>
Time range of interest: <start> to <end> (UTC)
Actions requested: suspend auto-deletion and retention purges; apply litigation hold; extend log retention;
  notify IR before any change to scoped systems.
Duration: until written release by Legal.
Approved by: <name, role>  Date/time: <…>
```

## 7. Acquisition report (summary for case file / counsel)

```
1. Case and authorization: case ID, requester, authorizer, legal context, scope.
2. Systems and evidence acquired: evidence register (section 3).
3. Methods and tools: per item; tool versions and hashes; write blocking; live vs dead and why.
4. Order of volatility followed and deviations (with reasons).
5. Integrity: acquisition hashes, verification results after each transfer.
6. Live-response footprint on suspect systems.
7. Chain of custody summary: holders, transfers, seals.
8. Storage and access controls.
9. Legal holds and retention actions.
10. Limitations and gaps (e.g. memory not captured because host was off; logs beyond retention).
11. Examiner statement: names, roles, dates. (Wording of any formal declaration to be provided by counsel.)
```

## 8. Gap-review checklist (reviewing someone else's collection)

| # | Question | Finding | Impact |
|---|---|---|---|
| 1 | Was acquisition authorized before it started, by whom? | | |
| 2 | Is the tool and version recorded, and was it run from trusted media? | | |
| 3 | Is there a SHA-256 from acquisition time (not computed days later)? | | |
| 4 | Do current hashes match? (`sha256sum -c`) | | |
| 5 | Is every custody transfer recorded with no time gaps? | | |
| 6 | Was output written off the suspect volume? | | |
| 7 | Was a write blocker used for dead acquisition (model/serial)? | | |
| 8 | Are times UTC with the collector clock offset recorded? | | |
| 9 | Were live actions on the host documented? | | |
| 10 | Is the master copy untouched and separate from the working copy? | | |
| 11 | Are relevant logs preserved beyond their retention date? | | |
| 12 | Were remediation actions (AV clean, reimage) performed before acquisition? | | |

Each "no" becomes a `gaps` entry in the JSON and a limitation in the report; it lowers downstream confidence
but does not automatically make the evidence useless — document and move on.
