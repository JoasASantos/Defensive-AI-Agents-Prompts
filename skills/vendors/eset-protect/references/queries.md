# ESET query recipes

ESET Connect has no event query language. Hunting over raw events happens in the **ESET Inspect console**; over the
API you combine parameter filters and AIP-160 `filter` strings (incidents). Detection engineering uses **ESET Inspect
XML rules**. Validate every recipe against your tenant and version.

## A. API recipes (script or MCP)
1. **All detections in the last 24 h, newest first**
   `eset_protect_api.py detections --since 24h --limit 500` → sort by `occurTime`.
2. **Detections on one host over 7 days (grouped)**
   `eset_protect_api.py detection-groups --device <deviceUuid> --since 7d`
3. **Open ESET Inspect incidents**
   `--filter 'incident.status == "INCIDENT_STATUS_OPEN"'`
4. **High-severity incidents created since a date**
   `--filter 'incident.severity == "INCIDENT_SEVERITY_LEVEL_HIGH" && incident.create_time >= timestamp("2026-12-01T00:00:00Z")'`
   (AIP-160 uses `AND`/`&&`; TODO-verify which operator form ESET accepts.)
5. **Incidents by name**: `--filter 'displayName.contains("ransom")'`
6. **Rare executables (prevalence)**: `executables --limit 1000` then keep `devicesCount <= 2` and no valid
   `signatures`; check `firstOccurTime` in the incident window.
7. **Devices with protection problems**: `devices --status DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED`
   (tamper or disabled modules are evidence during an incident).
8. **Is a hash already blocked?** `executables` → match `hashSha1`/`hashSha2256`, read `isBlocked`.
9. **Quarantined items for a file name**: `quarantine --file-name invoice.js --since 7d`
10. **Vulnerable devices in a group**: `vulns --group <deviceGroupUuid>`
11. **Did the isolation task run?** `task-runs <taskUuid>` → run status per device.

## B. ESET Inspect console hunting (manual, paste results back)
- Detections → filter: Severity ≥ Warning, Time = incident window, Computer = host → open → **Process tree**.
- Computers → host → **Events** tab: filter by Process name (`powershell.exe`, `rundll32.exe`, `mshta.exe`), time.
- Executables → search hash/name → **Computers** tab gives prevalence and first-seen per host.
- Search (top bar) for an IP, domain or hash across executables, processes and network connections.

## C. ESET Inspect rule snippets (XML)
Element names follow the ESET Inspect rule guide; TODO-verify against
https://help.eset.com/ei_rules/ (or the rule editor's built-in reference) before deploying via `siem.deploy_rule`.

12. **Office application spawning a script host** (T1566.001 / T1059)
```xml
<rule>
  <description>
    <name>Office app spawned script interpreter</name>
    <category>Execution</category>
    <severity>75</severity>
    <mitreattackid>T1059</mitreattackid>
  </description>
  <definition>
    <parentprocess>
      <condition component="FileItem" property="FileName" condition="is" value="winword.exe"/>
    </parentprocess>
    <process>
      <operations>
        <operation type="CreateProcess">
          <condition component="FileItem" property="FileName" condition="is" value="powershell.exe"/>
        </operation>
      </operations>
    </process>
  </definition>
</rule>
```
13. **Encoded PowerShell** (T1027 / T1059.001): process `FileName is powershell.exe` and command line
    `contains -enc` / `contains FromBase64String`, severity 60.
14. **LSASS access by non-system process** (T1003.001): `OpenProcess` operation targeting `lsass.exe`, exclude signed
    ESET and backup agents via exclusions, not in the rule.

Tune false positives with **EDR rule exclusions** (`create_edr_rule_exclusion`), scoped to the rule and the specific
executable or path, never global.
