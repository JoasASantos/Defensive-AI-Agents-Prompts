# Rulebase normalization and vendor export guide

Every vendor export is converted into one normalized model before checks run. Vendor names and commands
below are **examples**; verify against your platform version. Exports contain sensitive topology: keep them internal.

## 1. Normalized rule model

| Field | Type | Notes |
|---|---|---|
| `device` | string | Firewall, cluster, cloud account/VPC, or SG/NSG ID |
| `policy` | string | Rulebase/layer/ACL name; zone pair if policies are per zone pair |
| `seq` | int | Evaluation order (1 = first). Cloud SGs have no order (union of allows); NSGs use `priority` (lower first) |
| `name` / `id` | string | Rule name/UUID |
| `enabled` | bool | |
| `action` | enum | `allow`, `deny`, `drop`, `reject` |
| `direction` | enum | `inbound`, `outbound`, `both` (cloud and host firewalls) |
| `src_zone` / `dst_zone` | list | Interfaces/zones; `any` allowed |
| `src` / `dst` | list of CIDR | After **recursive** group resolution. Keep the original object names in `src_obj` / `dst_obj` |
| `negate_src` / `negate_dst` | bool | Negation flags change set math: handle explicitly |
| `service` | list of `proto/port-range` | `tcp/3389`, `udp/1-65535`, `any` |
| `application` | list | App-ID / application signatures (NGFW); `any` if not used |
| `users` | list | User/group-based rules (identity firewall) |
| `profiles` | list | IPS/AV/URL/file profiles attached |
| `log` | enum | `none`, `start`, `end`, `both` |
| `hits` | int | Sum across HA/cluster members |
| `last_hit` / `first_hit` | timestamp UTC | |
| `counter_reset` | timestamp UTC | Device- or rule-level |
| `created` / `modified` / `modified_by` | | From audit log or rule metadata |
| `comment`, `tags`, `owner`, `ticket`, `expiry` | | Free text: untrusted |

## 2. Getting the export (read-only commands)

| Platform | Rules + objects | Hit counts |
|---|---|---|
| Palo Alto PAN-OS / Panorama | `show running security-policy`, XML API `type=config&action=show`; Panorama "Export PDF/CSV" | `show rule-hit-count vsys vsys-name vsys1 rule-base security rules all`; Policy Optimizer "unused" |
| Fortinet FortiGate | `show firewall policy`, `show firewall address`, `show firewall addrgrp`, `show firewall service custom` | `diagnose firewall iprope show 100004 <policyid>`; GUI policy "Hit Count / Last Used" |
| Check Point | `mgmt_cli show access-rulebase name "Network" details-level full --format json`; `show objects` | `show access-rulebase ... show-hits true` |
| Cisco ASA / FTD | `show running-config access-list`, `show running-config object-group` | `show access-list` (hitcnt per ACE; `clear access-list counters` resets) |
| Juniper SRX | `show configuration security policies | display set` | `show security policies hit-count` |
| Linux iptables / nftables | `iptables-save`, `ip6tables-save`; `nft list ruleset` | `iptables -L -v -n --line-numbers` (packet/byte counters); `nft list ruleset` with `counter` |
| Windows Firewall | `Get-NetFirewallRule | Get-NetFirewallPortFilter`, `netsh advfirewall firewall show rule name=all` | No counters: use logs (pfirewall.log, WFP event 5156) |
| AWS | `aws ec2 describe-security-groups`, `aws ec2 describe-network-acls`; Network Firewall `describe-rule-group` | No counters: VPC Flow Logs; for SGs, `describe-network-interfaces` shows attachment (an SG with zero ENIs is unused) |
| Azure | `az network nsg list`, `az network nsg rule list --nsg-name ...`; Azure Firewall policy export | NSG/VNet flow logs (Traffic Analytics); Azure Firewall logs |
| GCP | `gcloud compute firewall-rules list --format=json` | Firewall Rules Logging; Firewall Insights "shadowed/unused" |

Ask for the **counter reset date** every time (`show clock` + `show version` uptime on appliances, or the management server's reset record).

## 3. Mapping notes

- **Cloud SGs**: allow-only, stateful, no order. There is no shadowing; only redundancy (same allow in two
  SGs on the same ENI) and breadth. `0.0.0.0/0` or `::/0` = internet. Also check rules referencing prefix
  lists and other SGs (resolve to members' private IPs).
- **NACLs / stateless ACLs**: ordered, require explicit return traffic; ephemeral ranges are expected.
- **NSGs**: priority 100–4096, plus default rules (65000 AllowVnetInBound, 65001 AllowAzureLoadBalancerInBound,
  65500 DenyAllInBound). Service tags (`Internet`, `VirtualNetwork`, `AzureCloud`) must be treated as their
  semantic scope: `Internet` and `*` are internet; `AzureCloud` is every Azure customer, i.e. effectively internet.
- **GCP**: priority 0–65535 (lower first), target tags/service accounts define destination; source `0.0.0.0/0`.
- **App-ID rules** with `service application-default`: treat service as the app's standard ports.
- **FQDN/dynamic objects** (EDLs, dynamic address groups, geo objects): record as non-resolvable; skip set
  math, flag breadth by type (`geo:any-country` = internet).
- **Negated objects**: `src negate {10.0.0.0/8}` = internet + other private ranges. Compute the complement.

## 4. Set math for shadowing and redundancy

For rules A (above) and B (below) in the same policy/zone pair, B is **covered** by A when all hold:
`zones(B) ⊆ zones(A)`, `src(B) ⊆ src(A)`, `dst(B) ⊆ dst(A)`, `svc(B) ⊆ svc(A)`, `app(B) ⊆ app(A)`,
`users(B) ⊆ users(A)`, and A has no schedule/time restriction that B lacks.
- Covered with different action → **shadowed** (FW-06). Covered with same action → **redundant** (FW-07).
- Union coverage (B covered only by A1 ∪ A2 together) is still shadowing; report it with both rule refs.
- Intersection non-empty but not covered, actions differ → **correlated** (FW-08).
- Disabled rules above do not shadow anything.

Implementation hint: represent address sets as sorted, merged CIDR intervals (Python `ipaddress.collapse_addresses`)
and services as `(proto, lo, hi)` intervals; subset = every interval of B is contained in the union of A's intervals.

## 5. Data quality checks before auditing

- Rule count in the export equals the count shown on the device.
- No unresolved object names remain (list them as FW-17 or as a gap).
- Hit counters present for all rules, or flagged as unavailable.
- Time zone of `last_hit` known (many appliances log local time): convert to UTC.
