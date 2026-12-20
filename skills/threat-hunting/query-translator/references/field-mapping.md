# Field mapping: neutral (OCSF) ↔ ECS ↔ vendor schemas

**These are common defaults, not guarantees.** Parsers, add-ons, data connectors and custom pipelines rename
fields. Before trusting any mapping, pull one raw event from the target (`siem.search … | take 1` / `| head 1`
/ `LIMIT 1`) and confirm the field exists and holds what you expect. Mark each mapping in the translation
as `exact`, `approx` or `missing`.

Abbreviations: **MDE** = Microsoft Defender XDR advanced hunting tables; **ASIM** = Microsoft Sentinel
normalized schemas; **CIM** = Splunk Common Information Model; **Sysmon** = raw Sysmon fields as indexed by
the Splunk Sysmon TA or Windows event forwarding; **UDM** = Google SecOps (Chronicle) Unified Data Model;
**Falcon** = CrowdStrike event fields in LogScale (Falcon Data Replicator / NG-SIEM); **S1** = SentinelOne
Singularity Data Lake (S1QL 2.0 / PowerQuery dot-notation); **QRadar** = event properties (many are
DSM-specific *custom* properties: names vary; check Log Activity → Event Properties).

## 1. Process execution

| Neutral (OCSF) | ECS | MDE (`DeviceProcessEvents`) | ASIM (`_Im_ProcessCreate`) | CIM (`Endpoint.Processes`) | Sysmon EID 1 | UDM (`PROCESS_LAUNCH`) | Falcon (`ProcessRollup2`) | S1 | QRadar | osquery |
|---|---|---|---|---|---|---|---|---|---|---|
| `process.name` | `process.name` | `FileName` | `TargetProcessName` (path; take basename) | `process_name` | (basename of `Image`) | basename of `target.process.file.full_path` | basename of `ImageFileName` (`FileName` in newer events) | `tgt.process.name` | "Process Name" (custom) | `processes.name` |
| `process.file.path` | `process.executable` | `FolderPath` (includes file name) | `TargetProcessName` | `process_path` | `Image` | `target.process.file.full_path` | `ImageFileName` (device path form `\Device\HarddiskVolumeN\…`) | `tgt.process.image.path` | "Process Path" (custom) | `processes.path` |
| `process.cmd_line` | `process.command_line` | `ProcessCommandLine` | `TargetProcessCommandLine` | `process` | `CommandLine` | `target.process.command_line` | `CommandLine` | `tgt.process.cmdline` | "Process CommandLine" (custom) | `processes.cmdline` |
| `process.pid` | `process.pid` | `ProcessId` | `TargetProcessId` | `process_id` | `ProcessId` | `target.process.pid` | `RawProcessId` (`TargetProcessId` is Falcon's internal ID) | `tgt.process.pid` | custom | `processes.pid` |
| `process.parent_process.name` | `process.parent.name` | `InitiatingProcessFileName` | `ActingProcessName` | `parent_process_name` | basename of `ParentImage` | basename of `principal.process.file.full_path` | `ParentBaseFileName` | `src.process.name` | "Parent Process Name" (custom) | join `processes` on `parent` = `pid` |
| `process.parent_process.cmd_line` | `process.parent.command_line` | `InitiatingProcessCommandLine` | `ActingProcessCommandLine` | `parent_process` | `ParentCommandLine` | `principal.process.command_line` | (join on `ParentProcessId` → parent's `TargetProcessId`) | `src.process.cmdline` | custom | join |
| `process.file.hashes` (SHA-256) | `process.hash.sha256` | `SHA256` | `TargetProcessSHA256` | `process_hash` (format varies) | `Hashes` (`SHA256=…,MD5=…` string; extract) | `target.process.file.sha256` | `SHA256HashData` | `tgt.process.image.sha256` | "SHA256 Hash" (custom) | `hash.sha256` (join on path) |
| `actor.user.name` | `user.name` | `AccountName` (+ `AccountDomain`) | `ActorUsername` | `user` | `User` (`DOMAIN\user`) | `principal.user.userid` | `UserName` | `src.process.user` | `username` | `users` join on `uid` |
| `device.hostname` | `host.name` | `DeviceName` (FQDN, lowercase) | `DvcHostname` | `dest` | `Computer` / `host` | `principal.hostname` | `ComputerName` (often via `aid_master` join on `aid`) | `endpoint.name` | `LOGSOURCENAME(logsourceid)` or "Machine Name" | host running osquery |
| integrity level | `process.Ext.token.integrity_level_name` (Elastic Defend) | `ProcessIntegrityLevel` | — | — | `IntegrityLevel` | — | `IntegrityLevel` (numeric) | `tgt.process.integrityLevel` | custom | — |

Pitfalls: Sysmon/CIM `process` and MDE `ProcessCommandLine` usually include the image path/argv[0]; some EDRs
store arguments only. Falcon `ImageFileName` uses `\Device\HarddiskVolumeN\` paths: compare with `endswith`.
In S1 process-creation events `src.process.*` is the **creator** (parent) and `tgt.process.*` the **created**
process; verify on a sample event because the meaning differs for other event types.

## 2. Network connections and flows

| Neutral (OCSF) | ECS | MDE (`DeviceNetworkEvents`) | Sentinel `CommonSecurityLog` (CEF firewall) | CIM (`Network_Traffic`) | Sysmon EID 3 | Zeek `conn.log` | UDM (`NETWORK_CONNECTION`) | Falcon (`NetworkConnectIP4`) | S1 | QRadar | osquery |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `src_endpoint.ip` | `source.ip` | `LocalIP` | `SourceIP` | `src_ip` / `src` | `SourceIp` | `id.orig_h` | `principal.ip` | `LocalAddressIP4` | `src.ip.address` | `sourceip` | `process_open_sockets.local_address` |
| `dst_endpoint.ip` | `destination.ip` | `RemoteIP` | `DestinationIP` | `dest_ip` / `dest` | `DestinationIp` | `id.resp_h` | `target.ip` | `RemoteAddressIP4` | `dst.ip.address` | `destinationip` | `remote_address` |
| `dst_endpoint.port` | `destination.port` | `RemotePort` | `DestinationPort` | `dest_port` | `DestinationPort` | `id.resp_p` | `target.port` | `RemotePort` | `dst.port.number` | `destinationport` | `remote_port` |
| `connection_info.protocol_name` | `network.transport` | `Protocol` | `Protocol` | `transport` | `Protocol` | `proto` | `network.ip_protocol` | `Protocol` (numeric) | `event.network.protocolName` | `PROTOCOLNAME(protocolid)` | `protocol` (numeric) |
| `traffic.bytes_out` | `source.bytes` | — | `SentBytes` | `bytes_out` | — | `orig_bytes` | `network.sent_bytes` | — | — | `BYTES` (flows: `sourcebytes`) | — |
| `traffic.bytes_in` | `destination.bytes` | — | `ReceivedBytes` | `bytes_in` | — | `resp_bytes` | `network.received_bytes` | — | — | flows: `destinationbytes` | — |
| duration | `event.duration` (ns) | — | — | `duration` | — | `duration` (s) | `network.session_duration` | — | — | flows: `lastpackettime - firstpackettime` | — |
| `dst_endpoint.hostname` | `destination.domain` | `RemoteUrl` | `DestinationHostName` | `dest_host` (varies) | `DestinationHostname` | (from dns/ssl/http logs) | `target.hostname` | — | `dst.domain` (varies) | custom | — |
| action | `event.outcome` / `event.action` | `ActionType` | `DeviceAction` | `action` | — | `conn_state` | `security_result.action` | — | `event.type` | `CATEGORYNAME(category)` | — |

## 3. DNS

| Neutral (OCSF DNS Activity) | ECS | MDE | Sentinel `DnsEvents` / ASIM `_Im_Dns` | CIM (`Network_Resolution`) | Sysmon EID 22 | Zeek `dns.log` | UDM (`NETWORK_DNS`) | Falcon (`DnsRequest`) | S1 | QRadar |
|---|---|---|---|---|---|---|---|---|---|---|
| `query.hostname` | `dns.question.name` | `DeviceEvents` `ActionType=="DnsQueryResponse"` → `AdditionalFields.DnsQueryString` | `Name` / `DnsQuery` | `query` | `QueryName` | `query` | `network.dns.questions.name` | `DomainName` | `event.dns.request` | custom |
| `query.type` | `dns.question.type` | (AdditionalFields) | `QueryType` / `DnsQueryTypeName` | `record_type` | — | `qtype_name` | `network.dns.questions.type` | `RequestType` | — | custom |
| `answers[].rdata` | `dns.answers.data` | (AdditionalFields) | `IPAddresses` / `DnsResponseName` | `answer` | `QueryResults` | `answers` | `network.dns.answers.data` | `IP4Records` | `event.dns.response` | custom |
| `rcode` | `dns.response_code` | — | `ResultCode` / `DnsResponseCodeName` | `reply_code` | `QueryStatus` | `rcode_name` | `network.dns.response_code` | — | — | custom |
| `src_endpoint.ip` | `source.ip` / `client.ip` | `LocalIP` | `ClientIP` / `SrcIpAddr` | `src` | (host) | `id.orig_h` | `principal.ip` | (`aid`) | `src.ip.address` | `sourceip` |

## 4. Web / proxy

| Neutral (OCSF HTTP Activity) | ECS | Sentinel ASIM `_Im_WebSession` | CIM (`Web`) | Zeek `http.log` | UDM | QRadar |
|---|---|---|---|---|---|---|
| `http_request.url.url_string` | `url.full` / `url.original` | `Url` | `url` | `host` + `uri` | `target.url` | `URL` (custom) |
| `http_request.url.hostname` | `url.domain` | `UrlHostname` (parser-dependent) | `dest` / `url_domain` | `host` | `target.hostname` | custom |
| `http_request.user_agent` | `user_agent.original` | `HttpUserAgent` | `http_user_agent` | `user_agent` | `network.http.user_agent` | "User Agent" (custom) |
| `http_request.http_method` | `http.request.method` | `HttpRequestMethod` | `http_method` | `method` | `network.http.method` | custom |
| `http_response.code` | `http.response.status_code` | `HttpStatusCode` | `status` | `status_code` | `network.http.response_code` | custom |
| `traffic.bytes_out` | `http.request.bytes` / `source.bytes` | `SrcBytes` | `bytes_out` | `request_body_len` | `network.sent_bytes` | custom |
| `actor.user.name` | `user.name` | `SrcUsername` | `user` | — | `principal.user.userid` | `username` |
| URL category | `url.category` (custom) | `UrlCategory` | `category` | — | `security_result.category_details` | custom |

## 5. Authentication / logon (Windows Security log)

| Neutral (OCSF Authentication) | ECS (winlogbeat / Elastic Agent) | Sentinel `SecurityEvent` | MDE `DeviceLogonEvents` | CIM (`Authentication`) | UDM (`USER_LOGIN`) | QRadar |
|---|---|---|---|---|---|---|
| event code | `event.code` / `winlog.event_id` | `EventID` | `ActionType` (`LogonSuccess`, `LogonFailed`) | `signature_id` | `metadata.product_event_type` | `QIDNAME(qid)` / "Event ID" |
| `user.name` (target) | `user.name` / `winlog.event_data.TargetUserName` | `TargetUserName` | `AccountName` | `user` | `target.user.userid` | `username` |
| `logon_type_id` | `winlog.logon.type` / `winlog.event_data.LogonType` | `LogonType` | `LogonType` (string: `Network`, `RemoteInteractive`…) | — (add-on specific) | `extensions.auth.mechanism` (`NETWORK`, `REMOTE_INTERACTIVE`, …) | "Logon Type" (custom) |
| `src_endpoint.ip` | `source.ip` | `IpAddress` | `RemoteIP` | `src` | `principal.ip` | `sourceip` |
| `src_endpoint.hostname` | `source.domain` / `winlog.event_data.WorkstationName` | `WorkstationName` | `RemoteDeviceName` | `src` (varies) | `principal.hostname` | custom |
| `dst_endpoint.hostname` | `host.name` | `Computer` | `DeviceName` | `dest` | `target.hostname` | `LOGSOURCENAME(logsourceid)` |
| auth package | `winlog.event_data.AuthenticationPackageName` | `AuthenticationPackageName` | `Protocol` | — | `extensions.auth.auth_details` | custom |
| status / outcome | `event.outcome` | `Status` / `SubStatus` (4625) | `ActionType` / `FailureReason` | `action` | `security_result.action` | custom |

Kerberos specifics (4768/4769): `TicketEncryptionType` (`0x17` = RC4-HMAC, `0x12` = AES256), `ServiceName`,
`TicketOptions`; ECS `winlog.event_data.TicketEncryptionType`; Sentinel `SecurityEvent` exposes them only
in `EventData` XML for some connectors: parse with `parse_xml()` / `extract()`.

## 6. Registry and file

| Neutral (OCSF) | ECS | MDE | CIM (`Endpoint.Registry` / `Endpoint.Filesystem`) | Sysmon | UDM | Falcon | osquery |
|---|---|---|---|---|---|---|---|
| `reg_key.path` | `registry.path` / `registry.key` | `RegistryKey` (`DeviceRegistryEvents`) | `registry_path` | `TargetObject` (EID 12/13/14) | `target.registry.registry_key` | `RegObjectName` (`RegGenericValueUpdate` etc.) | `registry.key` / `registry.path` |
| `reg_value.name` | `registry.value` | `RegistryValueName` | `registry_value_name` | (last element of `TargetObject`) | `target.registry.registry_value_name` | `RegValueName` | `registry.name` |
| `reg_value.data` | `registry.data.strings` | `RegistryValueData` | `registry_value_data` | `Details` | `target.registry.registry_value_data` | `RegStringValue` | `registry.data` |
| `file.path` | `file.path` | `FolderPath` (`DeviceFileEvents`) | `file_path` | `TargetFilename` (EID 11) | `target.file.full_path` | `TargetFileName` | `file.path` |
| `file.name` | `file.name` | `FileName` | `file_name` | basename of `TargetFilename` | basename | basename | `file.filename` |

Registry hive naming differs: Sysmon `HKLM\…` / `HKU\<SID>\…`; MDE `HKEY_LOCAL_MACHINE\…`; Elastic
`HKLM\…`; raw kernel paths `\REGISTRY\MACHINE\…`. Normalize with `endswith` on the stable tail.

## 7. TLS fingerprints

| Neutral | ECS | Zeek | UDM | Notes |
|---|---|---|---|---|
| JA3 client hash | `tls.client.ja3` | `ssl.log` `ja3` (package) | `network.tls.client.ja3` | JA3 is degraded by Chrome/Firefox TLS extension randomization (since 2023): prefer JA4 |
| JA3S server hash | `tls.server.ja3s` | `ja3s` (package) | `network.tls.server.ja3s` | |
| JA4 | custom (e.g. `tls.client.ja4`) | `ja4` (package) | vendor-specific | Not in ECS core at time of writing; verify field |
| SNI | `tls.client.server_name` | `server_name` | `network.tls.client.server_name` | |
| Cert SHA-1 | `tls.server.hash.sha1` | `x509.log` `fingerprint` | `network.tls.server.certificate.sha1` | |

## 8. Cloud control plane (pointer)

| Neutral (OCSF API Activity) | ECS | AWS CloudTrail | Azure Activity / Entra audit | GCP Audit |
|---|---|---|---|---|
| `api.operation` | `event.action` | `eventName` | `OperationNameValue` / `OperationName` | `protoPayload.methodName` |
| `actor.user.uid` | `user.id` | `userIdentity.arn` | `Caller` / `InitiatedBy` | `protoPayload.authenticationInfo.principalEmail` |
| `src_endpoint.ip` | `source.ip` | `sourceIPAddress` | `CallerIpAddress` | `protoPayload.requestMetadata.callerIp` |
| `api.response.error` | `event.outcome` | `errorCode` | `ActivityStatusValue` / `Result` | `protoPayload.status.code` |
| `cloud.region` | `cloud.region` | `awsRegion` | `ResourceGroup`/location | `resource.labels.location` |
