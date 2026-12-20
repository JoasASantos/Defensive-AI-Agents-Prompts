# Endpoint Health Dashboard: Panel Catalog

Each panel answers one question that should lead to an action. Each one lists the owner who acts. The
defaults below are overridden by org targets.

| # | Panel id | Question | Metric definition | Viz | Thresholds (default) | Drill-down | Owner |
|---|---|---|---|---|---|---|---|
| P1 | `edr_coverage_pct` | What share of in-scope assets has a healthy sensor? | Covered ÷ in-scope (independent inventory). Covered = join match, sensor state healthy/online, `last_seen ≤ 24 h` | stat + sparkline, delta vs previous period | warn < 98, bad < 95 | P9 unmanaged list | Endpoint team |
| P2 | `unmanaged_assets` | How many in-scope assets have no EDR? | Count of inventory assets with no EDR match by join key | stat | warn ≥ 1 server, bad ≥ 1 crown jewel | P9 | Endpoint team / asset owner |
| P3 | `silent_sensors_pct` | Which sensors have gone dark? | Sensors with `now − last_seen > 7 d` whose asset is still active, ÷ sensors | stat | warn > 1 %, bad > 3 % | P10 | Endpoint team |
| P4 | `tamper_events` | Is anyone disabling or removing the EDR? | Count of tamper, sensor-stop, uninstall and protection-off events (7 d), split explained/unexplained | timeseries (daily, stacked by explained) | bad ≥ 1 unexplained | event list → `edr-alert-investigation` | SOC |
| P5 | `isolated_now` | Which hosts are isolated right now and for how long? | Hosts with isolation state on; age = `now − isolated_at`; show median and P90 | table + stat | warn age > 24 h, bad > 72 h | case link | SOC / IR lead |
| P6 | `policy_drift` | Which assets run weaker than baseline policy? | Assets where effective mode ≠ baseline for group (prevent→detect, tamper protection off, exclusions > baseline) | bar by drift type | bad any crown jewel; warn > 0 | host list | Endpoint team |
| P7 | `outdated_agents_pct` | Are agents within supported builds? | Sensors with build older than N-2 or past vendor EoS ÷ sensors | bar by version (sorted by build, zero-based) | warn > 0, bad > 5 % or any EoS | host list | Endpoint team |
| P8 | `coverage_trend` | Is coverage improving? | Daily P1 over 90 d, target line at 98 % | timeseries | target line | P1 | Endpoint lead |
| P9 | `unmanaged_list` | Which assets do we need to deploy to? | Inventory rows with no EDR match: name, BU, owner, OS, criticality, source inventory, first seen | table (sorted by criticality) | n/a | CMDB record | Asset owner |
| P10 | `silent_list` | Which silent sensors are on hosts that are still online? | Silent sensors plus last activity in auth/DHCP/proxy logs | table | row flag if online-but-silent | `edr-alert-investigation` | SOC |
| P11 | `eol_os` | Which hosts run an end-of-life OS? | Hosts whose OS build is past vendor end of support (maintained lookup) | bar by OS + table | warn 1–10, bad > 10 or any internet-facing | host list | IT ops |
| P12 | `coverage_by_bu_os` | Where are the coverage gaps concentrated? | P1 split by business unit and OS family | bar (horizontal, sorted ascending) | per-bar colors as P1 | P9 filtered | BU IT |

## Metric notes
- **Denominator integrity.** The in-scope total must come from an independent source: CMDB, AD/Entra
  computer objects enabled and logged on ≤ 30 d, MDM, or cloud running instances. State which sources were used. Report
  exclusions (lab, appliances, OT with no supported agent) as a separate number, never silently.
- **Join key priority.** Use serial number, then cloud instance ID, then normalized hostname (lower case, strip the domain
  suffix, strip trailing `$`). Record the match rate. If fewer than 90 % of EDR devices match an inventory row,
  fix the join before publishing.
- **Healthy sensor.** The vendor state is online/healthy (`SensorHealthState == "Active"`, `status=normal`,
  `isActive=true`, etc.) and `last_seen ≤ 24 h`. Treat "degraded" or "impaired" as not healthy.
- **N-2.** Rank distinct agent builds published by the vendor. N is the latest GA build, not the most common
  one. If no vendor list is available, approximate and record a gap.
- **Durations** (isolation age, time-to-deploy): median and P90. Do not use the mean.
- **Explained tamper.** An event counts as explained when it matches an approved change ticket or a
  sanctioned upgrade/uninstall account and window. Show unexplained events in bad color with a label.

## Layout
```
Row 1  [P1 Coverage %] [P2 Unmanaged] [P3 Silent %] [P7 Outdated %] [P5 Isolated now] [P6 Drifted]
Row 2  [P8 Coverage trend 90d with target ...........] [P4 Tamper events/day .........]
Row 3  [P12 Coverage by BU/OS ..] [P7 Versions bar ..] [P11 EOL OS ..]
Row 4  [P9 Unmanaged list ..................] [P10 Silent-but-online list ...........]
```
