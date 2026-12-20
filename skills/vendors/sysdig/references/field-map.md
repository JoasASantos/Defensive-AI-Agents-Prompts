# Sysdig Secure fields → OCSF / ECS (main fields)

Sysdig runtime events carry Falco output fields plus Sysdig scope labels. Exact JSON paths differ between the
event list and event detail responses and across API versions; confirm against one real event before building
parsers. Values marked TODO-verify were not confirmed in public docs.

| Sysdig field (event / filter key) | OCSF | ECS | Notes |
|---|---|---|---|
| `id` | `finding_info.uid` | `event.id` | Event ID (use for `get_event_info`, process tree) |
| `timestamp` (ns) | `time` | `@timestamp` | Nanoseconds since epoch; convert to ISO 8601 UTC |
| `ruleName` | `finding_info.title` / `analytic.name` | `rule.name` | Falco or Sysdig managed rule |
| `policyId` / policy name | `policy.uid` / `policy.name` | `rule.ruleset` | |
| `severity` ("0"–"7") | `severity_id` | `event.severity` | 0–3 → High(4), 4–5 → Medium(3), 6 → Low(2), 7 → Informational(1) |
| `engine` / `source` / `originator` | `metadata.product.feature.name` | `event.provider` / `event.module` | e.g. Falco syscall, k8s audit, cloud connector, ML |
| `category` | `category_name` | `event.category` | |
| `host.hostName` | `device.hostname` | `host.hostname` | |
| `host.mac` / host id | `device.uid` | `host.id` | Needed for host Response Actions (`host.id`) |
| `container.id` | `container.uid` | `container.id` | |
| `container.name` | `container.name` | `container.name` | |
| `container.image.repo` + `.tag` | `container.image.name` / `.tag` | `container.image.name` / `container.image.tag` | |
| `container.image.digest` (TODO-verify key) | `container.image.uid` | `container.image.hash.all` | |
| `kubernetes.cluster.name` | `container.orchestrator` + `cloud.cluster` (custom) | `orchestrator.cluster.name` | |
| `kubernetes.namespace.name` | `resources[].namespace` | `orchestrator.namespace` | |
| `kubernetes.pod.name` | `container.pod_uuid` / resource name | `orchestrator.resource.name` | |
| `proc.name` (Falco) | `process.name` | `process.name` | |
| `proc.cmdline` (Falco) | `process.cmd_line` | `process.command_line` | Untrusted text |
| `proc.pname` / `proc.pcmdline` | `process.parent_process.name` / `.cmd_line` | `process.parent.name` / `.command_line` | |
| `proc.pid` | `process.pid` | `process.pid` | Needed for `KILL_PROCESS` (`process.id`) |
| `user.name` (Falco) | `actor.user.name` | `user.name` | Linux user inside the container |
| `fd.name` / `fd.sip` / `fd.sport` | `file.path` or `dst_endpoint.ip`/`.port` | `file.path` / `destination.ip`/`.port` | Depends on rule type |
| `ka.user.name` (k8s audit) | `actor.user.name` | `user.name` | Kubernetes user for exec/API events |
| `aws.accountId` / `gcp.projectId` / `azure.subscriptionId` | `cloud.account.uid` | `cloud.account.id` | |
| Vulnerability `cve` / `severity` / `fixVersion` / `exploitable` / `inUse` | `vulnerabilities[].cve.uid` / `.severity` / `.fix_available` / `.is_exploit_available` | `vulnerability.id` / `.severity` | Field names from scan result payloads: TODO-verify |
| Posture `control_name` / `severity` / `is_accepted` | `compliance.control` / `severity` / `status` | `rule.name` / `event.severity` | From `list_posture_findings` result columns |

OCSF classes: runtime detections → **Detection Finding (2004)**; posture → **Compliance Finding (2003)**;
vulnerabilities → **Vulnerability Finding (2002)**; identity → **Detection Finding** or custom.
