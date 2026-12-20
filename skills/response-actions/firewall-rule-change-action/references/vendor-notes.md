# Firewall rule change: per-vendor notes

No vendor is required. Map `fw.block_indicator` / `fw.change_rule` / `fw.get_rules` in `capabilities.yaml`.
Names below are commonly documented features; confirm against your version's documentation.

| Product | Preferred block mechanism | Commit / apply | Backup & rollback | Caveats |
|---|---|---|---|---|
| Palo Alto Networks (PAN-OS / Panorama / Strata Cloud Manager) | External Dynamic List (IP/URL/domain) or Dynamic Address Group (tag via API) referenced by a top deny rule | Commit (partial commit by admin); Panorama: commit + push to device groups | Named config snapshot, `load config version`; config audit diff | Security policy matches pre-NAT IPs, post-NAT zones; EDL refresh interval (min 5 min) |
| Fortinet FortiGate / FortiManager | Threat feed (external connector) or address group in a top deny policy; quarantine via `diagnose user quarantine` | Immediate on FortiGate; FortiManager install policy package | Revision history / config backup | VDOM scope; policies matched top-down by sequence, not ID |
| Check Point (R8x / Smart-1 Cloud) | Network Feed / Updatable objects, or SAM rules (`fw sam`) for fast temporary blocks | Publish + Install Policy | Policy revisions (revert) | SAM rules are not in the rulebase: track them separately; installation takes minutes |
| Cisco Secure Firewall (FTD/FMC) | Security Intelligence block list (custom feed/list) | Deploy from FMC | Policy revision compare/rollback | SI blocks before ACP: fastest for indicators |
| Cisco ASA | Object-group + ACL entry at top, or `shun` for immediate temporary block | Immediate; `write memory` | `copy running-config` backup | `shun` drops existing connections; not persisted after reboot |
| Juniper SRX | Dynamic address feed (SecIntel) or address-set in a top policy | `commit confirmed <min>` (auto-rollback if not confirmed) | `rollback <n>` | Use `commit confirmed` for risky changes |
| pfSense / OPNsense | Alias (URL table / host list) used by a floating block rule | Apply changes | Config history (XML) restore | Floating rules evaluate before interface rules when "quick" is set |
| Sophos Firewall, SonicWall, WatchGuard | Address groups / threat feeds (where licensed) | Apply/save | Config backup | |
| Zscaler Internet Access | Custom URL category (block) or Firewall Control rule with IP/FQDN destination group | Save + Activate | Audit log + manual revert | Activation is tenant-wide; separate admins' pending changes are activated together: coordinate |
| Netskope (SSE / NG-SWG / Cloud Firewall) | Custom URL list / destination profile in a block policy at the top | Apply changes | Policy change log | Policy order matters; steering config decides what traffic is inspected |
| Cloud native (AWS Network Firewall, Azure Firewall, GCP Cloud NGFW) | Rule group with domain/IP list; Azure Firewall IP groups / threat intel deny mode | API/IaC deploy | IaC git history / previous revision | Prefer IaC change with PR when time allows; out-of-band console changes drift from IaC |

## Emergency change minimums (when no CAB is reachable)
1. Ticket number recorded (create one if missing). 2. Two-person rule: IC + NetOps on-call approve.
3. Backup taken. 4. Scoped change only. 5. Verification recorded. 6. Retro CAB review scheduled.

## Rule description template
`IR:<request_id> <incident_ref> <indicator-type> expires <YYYY-MM-DD> by <approver> - <one-line reason>`
Many platforms limit comment length (for example ~255 chars); keep request ID and expiry first.
