# PAN-OS log filter queries

Syntax used in Monitor → Logs, Panorama Monitor, the XML API (`type=log&query=...`, URL-encoded) and the Palo-MCP
`query` parameter. Check field names against your PAN-OS version (Monitor → Logs → filter builder).

## Syntax essentials
- Clause: `( field operator value )`; combine with `and`, `or`, `not`; group with parentheses.
- Operators: `eq`, `neq`, `geq`, `leq`, `in` (IP/subnet), `notin`, `contains` (strings, some fields).
- Common fields: `addr.src`, `addr.dst`, `port.dst`, `zone.src`, `zone.dst`, `user.src`, `app`, `rule`, `action`,
  `session_end_reason`, `bytes`, `bytes_sent`, `bytes_received`, `receive_time`, `severity`, `subtype`, `threatid`,
  `category`, `url` (URL log), `filedigest` (WildFire), `device_name`/`serial` (Panorama).
- Time: `( receive_time geq '2026/12/01 00:00:00' )` in the **firewall local time zone**.
- Severity: `informational`, `low`, `medium`, `high`, `critical` (`( severity geq high )`).
- Values with spaces or backslashes: quote them, `( user.src eq 'corp\jdoe' )`.

## Ready queries (log type in brackets)
1. **Everything about an IP** [threat, traffic, url]
   `( addr.src in 203.0.113.7 ) or ( addr.dst in 203.0.113.7 )`
2. **Threats not prevented** [threat]
   `( severity geq high ) and ( action eq alert or action eq allow )`
3. **Spyware / C2 signatures and DNS sinkhole hits** [threat]
   `( subtype eq spyware ) and ( severity geq medium )` then `( action eq sinkhole )`
4. **Internal hosts that resolved a sinkholed domain** [traffic]: replace with your configured sinkhole IP
   `( addr.dst in 198.51.100.10 )`  (default Palo Alto sinkhole FQDN `sinkhole.paloaltonetworks.com`; TODO-verify your setting)
5. **WildFire malicious verdicts** [wildfire]
   `( verdict eq malicious ) or ( verdict eq phishing )`  (field name TODO-verify per version)
6. **Large outbound transfers (exfil candidates)** [traffic]
   `( zone.dst eq untrust ) and ( bytes_sent geq 100000000 )`
7. **Unknown applications to the internet** [traffic]
   `( zone.dst eq untrust ) and ( app eq unknown-tcp or app eq unknown-udp )`
8. **RDP/SMB/WinRM crossing zones (lateral movement)** [traffic]
   `( port.dst eq 3389 or port.dst eq 445 or port.dst eq 5985 or port.dst eq 5986 ) and ( zone.src neq zone.dst )`
   (if `zone.src neq zone.dst` is not accepted on your version, list the zones explicitly)
9. **Denied outbound from one host (malware retrying)** [traffic]
   `( addr.src in 10.1.2.3 ) and ( action eq deny or action eq drop or action eq reset-both )`
10. **Malicious URL categories** [url]
    `( category eq malware ) or ( category eq phishing ) or ( category eq command-and-control ) or ( category eq newly-registered-domain )`
11. **Activity of a user** [traffic, url, threat]
    `( user.src eq 'corp\jdoe' )`
12. **Traffic hitting one rule (rule audit / zero hit check)** [traffic]
    `( rule eq 'Allow-Any-Outbound' )`
13. **Config changes by an admin** [config]
    `( admin eq 'jdoe' ) and ( receive_time geq '2026/12/01 00:00:00' )`
14. **Authentication failures / GlobalProtect brute force** [system, globalprotect, auth]
    `( eventid eq auth-fail )` · [globalprotect] `( status eq failure )` (field names TODO-verify per version)

## Operational commands (XML `type=op`; read-only `show`/`test` only)
| Question | Command (XML form) |
|---|---|
| Who is on this IP | `<show><user><ip-user-mapping><ip>10.1.2.3</ip></ip-user-mapping></user></show>` |
| Which IPs carry a DAG tag | `<show><object><registered-ip><all/></registered-ip></object></show>` |
| Which rule would match | `<test><security-policy-match><from>trust</from><to>untrust</to><source>10.1.2.3</source><destination>203.0.113.7</destination><destination-port>443</destination-port><protocol>6</protocol></security-policy-match></test>` |
| System info | `<show><system><info/></system></show>` |
| Live sessions from a host | `<show><session><all><filter><source>10.1.2.3</source></filter></all></session></show>` |
| Rule hit counts | `<show><rule-hit-count><vsys><vsys-name><entry name='vsys1'><rule-base><entry name='security'><rules><all/></rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>` (TODO-verify per version) |

## SIEM copies
If PAN-OS logs are forwarded to a SIEM, translate with `query-translator`. Common normalized names: Splunk
Add-on `pan:traffic`/`pan:threat` sourcetypes; Microsoft Sentinel `CommonSecurityLog | where DeviceVendor == "Palo Alto Networks"`;
Elastic `panw.panos.*` fields. Check the local schema first.
