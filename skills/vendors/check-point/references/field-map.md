# Check Point log fields to OCSF / ECS (main fields)

Field names as returned by `show-logs` (JSON keys of each log record). Names differ slightly by version and
blade; check a sample record from your server. Syslog/LEEF/CEF exports (Log Exporter) use other key names.

## Connection and threat logs

| Check Point field | OCSF | ECS | Notes |
|---|---|---|---|
| `time` | `time` | `@timestamp` | Epoch or ISO depending on output (`TODO-verify`) |
| `id` / `loguid` | `metadata.uid` | `event.id` | Use as evidence `ref` |
| `src` / `s_port` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` | |
| `dst` / `service` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` | `service` is the destination port |
| `proto` | `connection_info.protocol_num` | `network.iana_number` | |
| `action` | `disposition` / `action` | `event.action` | Accept, Drop, Reject, Prevent, Detect |
| `blade` / `product` | `metadata.product.feature.name` | `observer.product` / `event.module` | Firewall, IPS, Anti-Bot... |
| `origin` / `orig` | `device.hostname` (gateway) | `observer.name` / `observer.ip` | Gateway that logged |
| `rule` / `rule_name` / `rule_uid` / `layer_name` | `firewall_rule.uid` / `.name` | `rule.id` / `rule.name` / `rule.ruleset` | |
| `src_user_name` / `user` | `actor.user.name` | `user.name` / `source.user.name` | Identity Awareness |
| `src_machine_name` | `src_endpoint.hostname` | `source.domain` | |
| `xlatesrc` / `xlatedst` | `src_endpoint.intermediate_ips` / `dst_endpoint.intermediate_ips` | `source.nat.ip` / `destination.nat.ip` | NAT |
| `bytes` / `packets` | `traffic.bytes` / `traffic.packets` | `network.bytes` / `network.packets` | |
| `ifdir` / `ifname` | `connection_info.direction` | `network.direction` / `observer.ingress.interface.name` | |

## Threat Prevention fields

| Check Point field | OCSF | ECS | Notes |
|---|---|---|---|
| `protection_name` / `protection_id` | `finding_info.title` / `finding_info.uid` | `rule.name` / `rule.id` | IPS / Anti-Bot signature |
| `malware_family` / `malware_action` | `malware[].name` / `malware[].classification_ids` | `threat.software.name` | |
| `severity` / `confidence_level` | `severity` / `confidence` | `event.severity` | |
| `attack_info` / `industry_reference` | `finding_info.desc` / `vulnerabilities[].cve.uid` | `vulnerability.id` | CVE references |
| `resource` | `url.url_string` | `url.full` | URL Filtering, Anti-Bot |
| `file_name` / `file_sha256` / `file_md5` | `file.name` / `file.hashes` | `file.name` / `file.hash.sha256` / `file.hash.md5` | Threat Emulation |
| `appi_name` / `app_risk` | `app_name` / custom | `network.application` | Application Control |

## Management API objects

| Check Point field | OCSF | ECS |
|---|---|---|
| `uid` / `name` | `resource.uid` / `resource.name` | — |
| `ipv4-address` (host) / `subnet4` + `mask-length4` (network) | `device.ip` / `network` | `host.ip` |
| Rule `rule-number`, `action`, `source[]`, `destination[]`, `service[]`, `enabled`, `hits` | `firewall_rule.*` | `rule.*` |
