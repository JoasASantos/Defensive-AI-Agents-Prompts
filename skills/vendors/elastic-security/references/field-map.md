# Elastic Security (ECS) ↔ OCSF field map (main fields)

Elastic is natively ECS, so the "ECS" column is what you query. OCSF names follow the neutral terms used by
the core skills. Check your mapping: some integrations keep vendor fields under their own namespace.

| Concept | ECS / Elastic field | OCSF |
|---|---|---|
| Event time | `@timestamp` | `time` |
| Event category / action | `event.category`, `event.type`, `event.action` | `category_uid`, `class_uid`, `activity_id` |
| Host name / ID | `host.name`, `host.id` | `device.hostname`, `device.uid` |
| Host IP / OS | `host.ip`, `host.os.name`, `host.os.platform` | `device.ip`, `device.os.name` |
| Elastic Agent / endpoint ID | `agent.id` (used as `endpoint_ids` in response actions) | `device.agent_list[].uid` |
| User | `user.name`, `user.domain`, `user.id` | `actor.user.name`, `actor.user.domain`, `actor.user.uid` |
| Process | `process.name`, `process.executable`, `process.pid`, `process.entity_id` | `process.name`, `process.file.path`, `process.pid`, `process.uid` |
| Command line | `process.command_line`, `process.args` | `process.cmd_line` |
| Parent process | `process.parent.name`, `process.parent.entity_id`, `process.parent.command_line` | `process.parent_process.name`, `.uid`, `.cmd_line` |
| Ancestry (Defend) | `process.Ext.ancestry` | `process.lineage` |
| Hashes | `process.hash.sha256`, `file.hash.sha256`, `file.hash.md5` | `process.file.hashes[]`, `file.hashes[]` |
| Code signature | `process.code_signature.subject_name`, `.trusted` | `process.file.signature.certificate.subject` |
| File | `file.path`, `file.name`, `file.extension` | `file.path`, `file.name`, `file.type` |
| Registry | `registry.path`, `registry.value`, `registry.data.strings` | `reg_key.path`, `reg_value.name`, `reg_value.data` |
| Network | `source.ip`, `source.port`, `destination.ip`, `destination.port`, `network.transport`, `network.direction` | `src_endpoint.ip`, `src_endpoint.port`, `dst_endpoint.ip`, `dst_endpoint.port`, `connection_info.protocol_name`, `connection_info.direction` |
| DNS | `dns.question.name`, `dns.resolved_ip` | `query.hostname`, `answers[].rdata` |
| URL | `url.full`, `url.domain` | `url.url_string`, `url.hostname` |
| Logon (Windows) | `event.code` (4624…), `winlog.logon.type`, `source.ip` | `class_uid` 3002 Authentication, `logon_type`, `src_endpoint.ip` |
| Alert ID | `kibana.alert.uuid` | `finding_info.uid` |
| Alert rule | `kibana.alert.rule.name`, `kibana.alert.rule.uuid`, `kibana.alert.rule.rule_id` | `finding_info.title`, `rule.uid` |
| Alert severity / risk | `kibana.alert.severity`, `kibana.alert.risk_score` | `severity`, `risk_score` |
| Alert status | `kibana.alert.workflow_status` (`open`, `acknowledged`, `closed`) | `status` |
| Alert original time | `kibana.alert.original_time` | `finding_info.first_seen_time` |
| ATT&CK | `kibana.alert.rule.threat.tactic.id`, `.technique.id`, `threat.technique.id` | `attacks[].tactic.uid`, `attacks[].technique.uid` |
| Endpoint malware alert | `Endpoint.policy.applied.name`, `file.Ext.malware_classification.*` (TODO-verify per version) | `malware[]` |
