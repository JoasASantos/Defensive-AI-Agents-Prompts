# Exabeam CIM → OCSF / ECS (main fields)

Exabeam New-Scale normalises events to its Common Information Model (CIM). Names below are the common CIM
fields; confirm them against a parsed sample in your tenant (parsers differ by product and release).

| Exabeam CIM | OCSF | ECS | Notes |
|---|---|---|---|
| `time` / `approxLogTime` | `time` | `@timestamp` | Epoch ms in API rows; convert to UTC ISO 8601 |
| `vendor`, `product` | `metadata.product.vendor_name`, `metadata.product.name` | `observer.vendor`, `observer.product` | Use to select the data source |
| `activity_type` | `class_name` / `activity_name` | `event.category` / `event.action` | e.g. `authenticate`, `process-create` |
| `outcome` | `status` | `event.outcome` | `success` / `fail` |
| `user` | `actor.user.name` | `user.name` | |
| `domain` (user domain) | `actor.user.domain` | `user.domain` | Same name is also used for DNS domains in some parsers: check context |
| `email_address` | `actor.user.email_addr` | `user.email` | |
| `src_ip` | `src_endpoint.ip` | `source.ip` | |
| `src_host` | `src_endpoint.hostname` | `source.domain` / `host.name` | |
| `dest_ip` | `dst_endpoint.ip` | `destination.ip` | |
| `dest_port` | `dst_endpoint.port` | `destination.port` | |
| `dest_host` / `host` | `dst_endpoint.hostname` / `device.hostname` | `destination.domain` / `host.name` | |
| `process_name` | `process.name` | `process.name` | |
| `process_command_line` | `process.cmd_line` | `process.command_line` | |
| `process_path` | `process.file.path` | `process.executable` | |
| `parent_process_name` | `process.parent_process.name` | `process.parent.name` | |
| `hash_sha256` | `file.hashes[].value` (SHA-256) | `file.hash.sha256` / `process.hash.sha256` | |
| `file_name`, `file_path` | `file.name`, `file.path` | `file.name`, `file.path` | |
| `url` | `url.url_string` | `url.full` | |
| `country` | `src_endpoint.location.country` | `source.geo.country_name` | |
| `bytes_out` / `bytes_in` | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` | |

Threat Center objects
| Exabeam | Neutral meaning |
|---|---|
| `caseId`, `caseNumber` | `subject.id` of a case (`case.get`) |
| `alertId`, `alertName` | Alert (`siem.get_alert`) |
| `riskScore` | Vendor risk score (not a verdict) |
| `stage` | Case workflow state (e.g. `CLOSED`) |
| `priority` | Vendor priority → map to `severity` after applying conventions |
