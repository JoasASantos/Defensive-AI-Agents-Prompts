# Securonix attributes → OCSF / ECS (main fields)

Securonix normalises events into a fixed attribute set; the meaning of some attributes (for example
`transactionstring1`, `customstring*`) is set per resource group parser. Confirm in the console's attribute
mapping before relying on a field.

| Securonix attribute | OCSF | ECS | Notes |
|---|---|---|---|
| `eventtime` / `datetime` | `time` | `@timestamp` | Spotter filters use `eventtime_from/_to` |
| `resourcegroupname`, `rg_functionality`, `rg_vendor` | `metadata.product.name` / category | `observer.product` / `event.dataset` | Select the data source |
| `deviceaction` / `categoryoutcome` | `activity_name` / `status` | `event.action` / `event.outcome` | |
| `baseeventid` | `metadata.event_code` | `event.code` | Windows event IDs |
| `accountname` | `actor.user.name` | `user.name` | Activity account |
| `sourceusername` / `destinationusername` | `actor.user.name` / `user.name` (target) | `source.user.name` / `user.target.name` | |
| `sourceaddress` | `src_endpoint.ip` | `source.ip` | |
| `sourcehostname` | `src_endpoint.hostname` | `source.domain` / `host.name` | |
| `destinationaddress` | `dst_endpoint.ip` | `destination.ip` | |
| `destinationhostname` | `dst_endpoint.hostname` | `destination.domain` | |
| `destinationport` | `dst_endpoint.port` | `destination.port` | |
| `requesturl` | `url.url_string` | `url.full` | |
| `sourceprocessname` | `process.name` | `process.name` | |
| `transactionstring1` / `customstring*` | `process.cmd_line` (when mapped) | `process.command_line` | Parser-specific: verify |
| `filename` / `filepath` | `file.name` / `file.path` | `file.name` / `file.path` | |
| `bytesin` / `bytesout` | `traffic.bytes_in` / `traffic.bytes_out` | `destination.bytes` / `source.bytes` | Verify attribute names |
| `ipaddress` geo attributes (`ipcountry*`) | `src_endpoint.location.country` | `source.geo.country_name` | Enriched fields vary |

Incident / violation objects
| Securonix | Neutral meaning |
|---|---|
| `incidentId` | `subject.id` of a case |
| `violatorId`, `violatorText`, `entity` | Primary entity of the incident |
| `policyname`, `threatname` | Detection that fired (policy) / threat model |
| `riskscore` | Vendor risk (not a verdict) |
| `status`, `priority`, `workflowName` | Case state; map priority to severity after applying conventions |
