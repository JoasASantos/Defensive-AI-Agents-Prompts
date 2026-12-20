# Darktrace fields → OCSF / ECS (main fields)

Darktrace model-alert and device field names vary by version and by MCP tool output; confirm against a sample
response (`TODO-verify` per version).

| Darktrace | OCSF | ECS | Notes |
|---|---|---|---|
| model alert / breach id (`pbid`) | `finding_info.uid` | `event.id` | |
| model name (`model.name`) | `finding_info.title` | `rule.name` | e.g. "Anomalous Connection / ..." |
| model category / tags | `finding_info.types[]` | `rule.category` | |
| breach score (0–1) / AI Analyst incident score | `risk_score` / `severity_id` (derived) | `event.risk_score` | scale differs: normalize |
| breach time | `time` / `finding_info.first_seen_time` | `@timestamp` | UTC epoch ms in raw API |
| device id (`did`) | `device.uid` | `host.id` | |
| device hostname / IP / MAC | `device.hostname` / `device.ip` / `device.mac` | `host.name` / `host.ip` / `host.mac` | |
| device tags / type | `device.labels` / `device.type` | `tags` / `host.type` | |
| AI Analyst incident id / title | `incident.uid` / `incident.title` (Incident Finding) | `event.id` / `message` | |
| `@fields.source_ip` / `dest_ip` | `src_endpoint.ip` / `dst_endpoint.ip` | `source.ip` / `destination.ip` | Advanced Search |
| `@fields.dest_port`, `@fields.proto` | `dst_endpoint.port`, `connection_info.protocol_name` | `destination.port`, `network.transport` | |
| `@fields.query` (dns) | `query.hostname` | `dns.question.name` | |
| `@fields.host`, `@fields.uri`, `@fields.user_agent` | `http_request.url.hostname`, `.url.path`, `.user_agent` | `url.domain`, `url.path`, `user_agent.original` | |
| `@fields.server_name` (ssl) | `tls.sni` | `tls.client.server_name` | |
| credential seen | `actor.user.name` | `user.name` | |
| Autonomous Response action | `remediation` / Remediation Activity | `event.action` | |
| email (EMAIL) sender / recipient / subject | `email.from` / `email.to` / `email.subject` | `email.from.address` / `email.to.address` / `email.subject` | |
