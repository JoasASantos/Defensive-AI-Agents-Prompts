# Authorization, deconfliction and abort plan

## Authorization record (all fields required)
```
Authorization ID:        <change/ticket ref>
Engagement type:         detection validation | purple exercise | adversary emulation
Approver (name, role):   <must have authority over the in-scope assets>
Asset owner(s) informed: <names>
Operator(s):             <names; the people who execute commands>
Window (UTC):            <start> – <end>
In-scope hosts/accounts: <explicit list; no wildcards for production>
Environment:             lab | test | production (production requires this line: "Production approved: yes, by <name>")
Techniques in scope:     <ATT&CK IDs>
Out of scope:            DCs, IdP, backups, payment systems, real user data, internet egress except <test endpoint>
Payloads:                benign / atomic tests at pinned version <commit or release>
SOC handling:            blind (handle normally) | informed (tag as benign_true_positive)
Abort contact:           <name, out-of-band phone>
Rollback:                VM snapshots <ids> | cleanup per test
Signed / recorded at:    <UTC timestamp, link>
```

## Deconfliction message (start)
```
[PURPLE TEST START] <auth id> — window <start>–<end> UTC
Hosts: <list>. Marker prefix: <MARKER>. Operator: <name>. Abort: <contact>.
SOC mode: <blind|informed>. Any alert WITHOUT the marker on these hosts is NOT the test: triage normally.
```

## Deconfliction message (end)
```
[PURPLE TEST END] <auth id> — executed <n> tests; cleanup verified <yes/partial>. Leftovers: <list or none>.
```

## Abort triggers
- Activity on a host outside scope.
- Service degradation reported by owner or monitoring.
- A test persists or spreads after cleanup.
- Real, unexplained alert on a test host (route to alert-triage, do not mask).
- Approver or SOC requests stop.

On abort: stop all tests, run cleanup for executed tests, notify SOC and approver, record the time and reason.
