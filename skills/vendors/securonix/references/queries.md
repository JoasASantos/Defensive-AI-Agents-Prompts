# Securonix Spotter cookbook

Spotter syntax: `index = <index> AND <attribute> = "<value>" [AND|OR …] [| STATS <attribute>]`.
Attribute names are Securonix normalised attributes, but which attribute holds what depends on the **resource
group** parser (check a sample event and the attribute mapping in the console). Resource-group values
(`rg_functionality`, `resourcegroupname`) below are examples: list yours with
`index = activity | STATS rg_functionality`.

Run with the script (adds `index=activity` when your query has no `index=`):
`python3 scripts/securonix_api.py activity '<query>' --since 24h --max 500`
Violations: `python3 scripts/securonix_api.py violations '<query>' --since 7d`

| # | Question | Spotter query |
|---|---|---|
| 1 | Failed Windows logons for a user | `index = activity AND rg_functionality = "Microsoft Windows" AND baseeventid = "4625" AND accountname = "jdoe" \| STATS sourceaddress` |
| 2 | Password spray: sources hitting many accounts | `index = activity AND baseeventid = "4625" \| STATS sourceaddress accountname` |
| 3 | Successful logon from a new source after failures | `index = activity AND accountname = "jdoe" AND (baseeventid = "4624" OR baseeventid = "4625")` (sort by time, look for fail→success) |
| 4 | All violations for a violator | `index = violation AND accountname = "jdoe" \| STATS policyname` (`policyname` attribute: verify) |
| 5 | Top violators for one policy | `index = violation AND policyname = "<policy>" \| STATS violator accountname` |
| 6 | Encoded PowerShell (EDR/Sysmon resource group) | `index = activity AND sourceprocessname CONTAINS "powershell" AND (transactionstring1 CONTAINS "-enc" OR transactionstring1 CONTAINS "EncodedCommand")` (command-line attribute varies: verify) |
| 7 | Host talking to a suspicious IP | `index = activity AND destinationaddress = "203.0.113.10" \| STATS sourceaddress accountname` |
| 8 | Proxy hits to a domain | `index = activity AND rg_functionality = "Web Proxy" AND requesturl CONTAINS "evil.example" \| STATS accountname sourceaddress` |
| 9 | DNS lookups of a domain | `index = activity AND rg_functionality = "DNS" AND destinationhostname CONTAINS "evil.example" \| STATS sourceaddress` (attribute: verify) |
| 10 | Large outbound transfers by a user | `index = activity AND accountname = "jdoe" AND bytesout > 100000000 \| STATS destinationhostname` (numeric operators and `bytesout` attribute: verify) |
| 11 | Privileged group membership changes | `index = activity AND (baseeventid = "4728" OR baseeventid = "4732" OR baseeventid = "4756") \| STATS accountname destinationusername` |
| 12 | Is an entity on a watchlist | `index = watchlist AND watchlistname = "Flight Risk Users"` or API `GET /incident/checkIfWatchlisted?entityId=jdoe&watchlistname=…` |

Time ranges are not part of the query: pass `eventtime_from`/`eventtime_to` (activity) or
`generationtime_from`/`generationtime_to` (violations) in `MM/dd/yyyy HH:mm:ss`; the script does this from `--since`.

Tips
- `| STATS` results are aggregated; drop it to get raw events for evidence.
- Paging: keep the returned `queryId` and pass it back (`--query-id`) until no events return.
- A query with no hits on a resource group you did not confirm exists proves nothing: report it as a gap.
