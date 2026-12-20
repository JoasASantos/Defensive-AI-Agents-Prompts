# Darktrace Advanced Search: essentials and ready queries

Advanced Search indexes Darktrace's protocol metadata (Zeek-derived) with a Lucene-style syntax. Field names below are
the commonly seen `@type` / `@fields.*` names; **confirm them with the MCP tool `get_advanced_search_syntax`** and the
field list in the Advanced Search UI for your version before relying on results (`TODO-verify` per version).

## Essentials
- Filter by log type: `@type:conn`, `@type:dns`, `@type:http`, `@type:ssl`, `@type:smb`, `@type:kerberos`, `@type:ssh`, `@type:notice`.
- Fields: `@fields.source_ip`, `@fields.dest_ip`, `@fields.dest_port`, `@fields.proto`, `@fields.query` (dns),
  `@fields.host`, `@fields.uri`, `@fields.user_agent` (http), `@fields.server_name` (ssl), `@fields.orig_bytes` / `@fields.resp_bytes`.
- Boolean `AND`, `OR`, `NOT`; quotes for exact strings; `*` wildcard; ranges `[a TO b]`.
- Keep the time window short (≤ 24 h) for broad queries; count first, then page.

## Ready queries
1. All connections from a device: `@type:conn AND @fields.source_ip:"10.1.2.3"`
2. Who talked to a suspicious IP: `@type:conn AND @fields.dest_ip:"203.0.113.10"`
3. Hosts resolving a domain (scope): `@type:dns AND @fields.query:*evil-example.com`
4. Long DNS names (tunnelling check, then inspect length): `@type:dns AND @fields.query:/.{60,}/` (`TODO-verify` regex support)
5. TLS SNI pivot: `@type:ssl AND @fields.server_name:*example.org`
6. HTTP with a rare/odd user agent: `@type:http AND @fields.user_agent:*python-requests*`
7. Direct-to-IP HTTP: `@type:http AND @fields.host:/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/`
8. SMB admin-share access: `@type:smb AND (@fields.path:*ADMIN$* OR @fields.path:*C$*)`
9. Large outbound transfer: `@type:conn AND @fields.source_ip:"10.1.2.3" AND @fields.orig_bytes:[100000000 TO *]`
10. RDP/SSH/WinRM to many hosts from one source: `@type:conn AND @fields.source_ip:"10.1.2.3" AND @fields.dest_port:(3389 OR 22 OR 5985 OR 5986)`
11. Kerberos for one account: `@type:kerberos AND @fields.client:*jdoe*`
12. Notices (Zeek notice log): `@type:notice AND @fields.source_ip:"10.1.2.3"`

## MCP-native pivots (no query language)
- `get_model_alerts` (time window, min score, device), `get_incident_groups`, `get_incident_events`.
- `get_device_activity` / `get_detailed_events` for one device and window.
- `search_emails` with `get_email_search_filters` for the filter names.
- `get_forensic_search_syntax` before searching forensic evidence.
