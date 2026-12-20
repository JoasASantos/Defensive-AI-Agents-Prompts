# Velociraptor field map (main fields)

Velociraptor columns depend on the artifact. These are the common built-in artifacts; confirm with a
`LIMIT 1` query before mapping.

| Velociraptor (artifact.column) | OCSF | ECS |
|---|---|---|
| `clients.client_id` | `device.uid` | `agent.id` |
| `clients.os_info.fqdn` / `Fqdn` | `device.hostname` | `host.hostname` |
| `clients.os_info.system` | `device.os.name` | `host.os.family` |
| `clients.os_info.release` | `device.os.version` | `host.os.version` |
| `clients.last_ip` | `device.ip` | `host.ip` |
| `clients.last_seen_at` (epoch µs) | `device.last_seen_time` | `@timestamp` (agent check-in) |
| `clients.labels` | `device.groups` | `host.labels` (custom) / `tags` |
| `Pslist.Pid` | `process.pid` | `process.pid` |
| `Pslist.Ppid` | `process.parent_process.pid` | `process.parent.pid` |
| `Pslist.Name` | `process.name` | `process.name` |
| `Pslist.Exe` | `process.file.path` | `process.executable` |
| `Pslist.CommandLine` | `process.cmd_line` | `process.command_line` |
| `Pslist.Username` | `process.user.name` | `user.name` |
| `Pslist.CreateTime` | `process.created_time` | `process.start` |
| `Pslist.Hash.SHA256` | `process.file.hashes[sha256]` | `process.hash.sha256` |
| `Netstat.Laddr.IP` / `Laddr.Port` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` |
| `Netstat.Raddr.IP` / `Raddr.Port` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| `Netstat.Status` | `connection_info.state` (TODO-verify) | `network.connection.state` (custom) |
| `FileFinder.OSPath` | `file.path` | `file.path` |
| `FileFinder.Size` | `file.size` | `file.size` |
| `FileFinder.Mtime` | `file.modified_time` | `file.mtime` |
| `FileFinder.Hash.SHA256` | `file.hashes[sha256]` | `file.hash.sha256` |
| `EvtxHunter.EventID` | `metadata.event_code` | `event.code` |
| `EvtxHunter.Channel` | `metadata.log_name` | `winlog.channel` |
| `flows.session_id` | `metadata.correlation_uid` (collection ID) | `event.id` (custom) |
| `hunts.hunt_id` | n/a | n/a (custom `velociraptor.hunt_id`) |
