# Data collection and normalization for coverage reconciliation

When no tool is mapped to a capability, ask the analyst for these exports (CSV or JSON). Generic console
paths are given; exact menu names vary by product and version.

## Sources and minimum columns

| Source | How to get it (generic) | Minimum columns |
|---|---|---|
| EDR sensor list | EDR console → hosts/endpoints/devices → export all (include inactive) | hostname, sensor_id, os, os_version, sensor_version, last_seen, policy_group, prevention_mode, tamper_protection, health/RFM, serial or MAC |
| AD computers | `Get-ADComputer -Filter * -Properties lastLogonTimestamp,operatingSystem,OperatingSystemVersion,Enabled,DistinguishedName` | name, dNSHostName, OS, enabled, lastLogonTimestamp (converted), OU |
| Entra / Intune / MDM | MDM console → devices → export | device name, serial, OS, compliance, last check-in, primary user |
| CMDB | Configuration items of class computer/server/VM | name, FQDN, serial, lifecycle status, environment, owner, criticality |
| AWS | `aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,PrivateDnsName,State.Name,Tags]"` per region/account | instance id, name tag, state, platform |
| Azure | `az vm list -d --query "[].{name:name,id:vmId,power:powerState,os:storageProfile.osDisk.osType}"` | vmId, name, powerState |
| GCP | `gcloud compute instances list --format=json` | id, name, status |
| Network discovery | DHCP leases, NAC, vulnerability scanner assets | hostname, MAC, IP, last seen |

## Normalization rules
1. Lowercase every hostname; strip the DNS suffix to form `host_key`; keep the FQDN separately.
2. Truncate to 15 characters when joining with NetBIOS-only sources.
3. Convert `lastLogonTimestamp` (Windows FILETIME) to UTC ISO 8601. It replicates only every ~9–14 days:
   treat it as "active within ~14 d", never as exact.
4. Prefer serial / cloud instance ID / VM UUID over names when both sides have them.
5. Record the export time of each file; drop rows for cloud instances in `terminated`/`deallocated` state.
6. Keep a mapping table `host_key → all identifiers` in the output for auditability.

## Typical root causes to put in the fix column
| State | Common root cause | Fix suggestion |
|---|---|---|
| unmanaged | Not in software-deployment collection, new OU, golden image without sensor, BYOD | Add to deployment collection/GPO/MDM profile; bake sensor in image |
| stale | Laptop offline, decommissioned but not removed, sensor service crashed, proxy blocks cloud | Confirm with IdP/VPN activity; repair or retire |
| covered_degraded | Unsupported kernel (Linux RFM), outdated sensor, tamper protection disabled for troubleshooting | Update sensor ring; re-enable tamper protection; kernel support check |
| covered_detect_only | Left in audit after rollout, app-compat concerns | Staged move to prevent with exclusion tuning |
| duplicate_sensor | Cloned VM with sensor ID baked in, reimage | Fix image prep (vendor "golden image" flag); hide old record after 30 d |
