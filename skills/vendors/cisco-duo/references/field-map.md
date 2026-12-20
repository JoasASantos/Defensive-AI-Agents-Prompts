# Cisco Duo authentication log v2 → OCSF / ECS (main fields)

OCSF class: Authentication (3002). Duo Trust Monitor can return OCSF Detection Finding (2004) natively with
`formatter=1` (beta, per Admin API docs).

| Duo field | OCSF | ECS | Notes |
|---|---|---|---|
| `isotimestamp` / `timestamp` | `time` | `@timestamp` | `timestamp` is epoch seconds |
| `txid` | `metadata.uid` | `event.id` | |
| `event_type` | `activity_name` | `event.action` | `authentication` / `enrollment` |
| `result` | `status` (`success` / `failure`) | `event.outcome` | `fraud` → failure + finding |
| `reason` | `status_detail` | `event.reason` | e.g. `user_marked_fraud` |
| `factor` | `auth_protocol` / `mfa_factors` (approx.) | `cisco_duo.auth.factor` | |
| `user.name` | `user.name` | `user.name` | |
| `user.key` | `user.uid` | `user.id` | Duo user_id |
| `email` | `user.email_addr` | `user.email` | |
| `application.name` / `.key` | `service.name` / `dst_endpoint.svc_name` | `service.name` | |
| `access_device.ip` | `src_endpoint.ip` | `source.ip` | |
| `access_device.location.{city,state,country}` | `src_endpoint.location` | `source.geo.*` | |
| `access_device.os` / `.browser` | `device.os.name` / `http_request.user_agent` (approx.) | `user_agent.os.name` / `user_agent.name` | |
| `access_device.hostname` | `src_endpoint.hostname` | `source.domain` | Often null |
| `access_device.epkey` | `device.uid` | `host.id` | Duo endpoint key |
| `auth_device.name` | `device.name` (MFA device) | `cisco_duo.auth.auth_device.name` | Phone number or key name |
| `auth_device.ip` / `.location` | `device.ip` / `device.location` | `cisco_duo.auth.auth_device.ip` | Where the approval happened |
| `adaptive_trust_assessments` | `risk_level` / `risk_details` | — | Premier/Advantage |
| `trusted_endpoint_status` | `device.is_trusted` | — | |
