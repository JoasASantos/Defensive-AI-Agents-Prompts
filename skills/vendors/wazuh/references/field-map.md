# Wazuh 4.x fields ↔ OCSF / ECS (main fields)

Wazuh 4.x alerts use their own schema (decoders put source-specific fields under `data.*`). Wazuh 5.0 adopts the
Wazuh Common Schema (WCS), which is ECS-like: on 5.x, check the mapping and prefer the ECS column (TODO-verify).

| Concept | Wazuh 4.x field | OCSF | ECS |
|---|---|---|---|
| Event time | `timestamp` (also `@timestamp`) | `time` | `@timestamp` |
| Alert / document ID | `id`, `_id` | `finding_info.uid` | `event.id` |
| Rule ID / description | `rule.id`, `rule.description` | `finding_info.title`, `rule.uid` | `rule.id`, `rule.name` |
| Severity | `rule.level` (0–15) | `severity_id` (≈ 0–3 low, 4–7 medium, 8–11 high, 12–15 critical: local convention) | `event.severity` |
| Rule groups | `rule.groups` | `finding_info.types` | `tags` / `event.category` |
| ATT&CK | `rule.mitre.id`, `rule.mitre.tactic`, `rule.mitre.technique` | `attacks[].technique.uid`, `attacks[].tactic.name` | `threat.technique.id`, `threat.tactic.name` |
| Compliance tags | `rule.pci_dss`, `rule.gdpr`, `rule.hipaa`, `rule.nist_800_53`, `rule.tsc` | `compliance.requirements` | n/a |
| Agent | `agent.id`, `agent.name`, `agent.ip` | `device.uid`, `device.hostname`, `device.ip` | `agent.id`, `host.name`, `host.ip` |
| Manager / log path | `manager.name`, `location`, `decoder.name` | `metadata.product`, `metadata.log_name` | `observer.name`, `log.file.path` |
| Raw log | `full_log` | `raw_data` | `event.original` |
| Source IP / port | `data.srcip`, `data.srcport` | `src_endpoint.ip`, `src_endpoint.port` | `source.ip`, `source.port` |
| Destination IP / port | `data.dstip`, `data.dstport` | `dst_endpoint.ip`, `dst_endpoint.port` | `destination.ip`, `destination.port` |
| User | `data.srcuser`, `data.dstuser`, `data.win.eventdata.targetUserName` | `actor.user.name`, `user.name` | `user.name`, `user.target.name` |
| Windows event ID / channel | `data.win.system.eventID`, `data.win.system.channel` | `metadata.event_code` | `event.code`, `winlog.channel` |
| Process image / command line (Sysmon) | `data.win.eventdata.image`, `data.win.eventdata.commandLine` | `process.file.path`, `process.cmd_line` | `process.executable`, `process.command_line` |
| Process GUID / parent (Sysmon) | `data.win.eventdata.processGuid`, `data.win.eventdata.parentProcessGuid`, `data.win.eventdata.parentImage` | `process.uid`, `process.parent_process.uid`, `process.parent_process.file.path` | `process.entity_id`, `process.parent.entity_id`, `process.parent.executable` |
| Hashes (Sysmon) | `data.win.eventdata.hashes` (`SHA256=…,MD5=…`) | `process.file.hashes[]` | `process.hash.sha256` |
| Linux exec (auditd) | `data.audit.exe`, `data.audit.command`, `data.audit.pid`, `data.audit.ppid`, `data.audit.auid` | `process.file.path`, `process.pid`, `process.parent_process.pid`, `actor.user.uid` | `process.executable`, `process.pid`, `process.parent.pid`, `user.id` |
| FIM path / action | `syscheck.path`, `syscheck.event` | `file.path`, `activity_id` (File System Activity 1001) | `file.path`, `event.action` |
| FIM hashes / owner | `syscheck.sha256_after`, `syscheck.md5_after`, `syscheck.uname_after` | `file.hashes[]`, `file.owner.name` | `file.hash.sha256`, `file.owner` |
| FIM who-data | `syscheck.audit.user.name`, `syscheck.audit.process.name` | `actor.user.name`, `actor.process.name` | `user.name`, `process.name` |
| Vulnerability (states index) | `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`, `package.name`, `package.version` | `vulnerabilities[].cve.uid`, `.severity`, `.cvss[].base_score`, `affected_packages[]` | `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`, `package.name` |
| Agent inventory (API) | `syscollector` `processes.name`, `.cmd`, `.ppid`; `ports.local.port`, `ports.process` | `process.*`, `dst_endpoint.port` | `process.*`, `destination.port` |
