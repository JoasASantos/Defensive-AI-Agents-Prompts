# Safe pcap processing recipes

Offline, read-only commands for analysts (or an agent with a sandboxed shell) working on a capture.
Tested syntax is for Wireshark/tshark 3.6+ / 4.x, Zeek 5+/6+, Suricata 7. Flags can differ by version:
run `tshark -v`, `zeek --version`, `suricata -V` first.

## Ground rules
- Work on a **copy** in a dedicated, empty case directory. Record the original's SHA-256 before anything else:
  `sha256sum capture.pcapng > capture.pcapng.sha256` (chain of custody).
- Run parsers as an unprivileged user on an analysis host, not on a production server or your SOC workstation.
  Wireshark/tshark dissectors have had memory-safety CVEs; a hostile pcap is attacker input.
- **Never execute, open or render** carved objects. Export into a quarantine folder, hash them, and stop.
  Optionally zip them with password `infected` for transfer to the sandbox team.
- Never `tcpreplay` captures onto production networks.
- Do not paste extracted credentials or cookies into tickets: write `[REDACTED:secret]`.
- Large pcaps: split first (`editcap -i 3600 big.pcap part.pcap` splits per hour) or filter to the 5-tuple.

## 1. Inventory
```bash
capinfos -A capture.pcapng            # duration, packets, snaplen, start/end time, drops if recorded
capinfos -T -m capture.pcapng         # one-line machine-readable summary
tshark -r capture.pcapng -q -z io,phs # protocol hierarchy
tshark -r capture.pcapng -q -z conv,ip  # IP conversations (bytes each way, duration)
tshark -r capture.pcapng -q -z endpoints,ip
```
Snaplen < 1500 means payloads are truncated; note it in gaps.

## 2. Turn the pcap into Zeek logs (best first step)
```bash
mkdir zeek_out && cd zeek_out
zeek -C -r ../capture.pcapng LogAscii::use_json=T
# -C ignores bad checksums (common with offloaded NIC captures)
ls   # conn.log dns.log http.log ssl.log x509.log files.log weird.log notice.log ...
```
Add JA4 / JA3 if the packages are installed (`zkg install zeek/foxio/ja4`, `zkg install salesforce/ja3`),
then run `zeek -C -r ../capture.pcapng local`.

Quick looks with `zeek-cut` (TSV mode) or `jq` (JSON mode):
```bash
# longest connections
jq -r 'select(.duration!=null) | [.duration, ."id.orig_h", ."id.resp_h", ."id.resp_p", .service] | @tsv' conn.log | sort -rn | head
# bytes out per destination
jq -r '[."id.resp_h", (.orig_bytes // 0)] | @tsv' conn.log | awk '{b[$1]+=$2} END{for(d in b) print b[d], d}' | sort -rn | head
# TLS: SNI, validation, JA3
jq -r '[."id.resp_h", .server_name, .validation_status, .ja3] | @tsv' ssl.log | sort | uniq -c | sort -rn | head -30
```

## 3. Run Suricata offline against the pcap
```bash
mkdir suri_out
suricata -r capture.pcapng -l suri_out -k none
jq -r 'select(.event_type=="alert") | [.timestamp, .src_ip, .dest_ip, .dest_port, .alert.signature_id, .alert.signature] | @tsv' suri_out/eve.json | sort | uniq -c | sort -rn
```

## 4. Targeted tshark extractions
```bash
# Restrict to one conversation (write a smaller pcap for the case)
tshark -r capture.pcapng -Y 'ip.addr==10.1.2.3 && ip.addr==203.0.113.7' -w conv.pcapng

# DNS queries and answers
tshark -r capture.pcapng -Y dns -T fields -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type -e dns.a -e dns.flags.rcode

# HTTP requests (method, host, URI, UA)
tshark -r capture.pcapng -Y http.request -T fields -e frame.time_epoch -e ip.src -e http.host -e http.request.method -e http.request.uri -e http.user_agent

# TLS Client Hello: SNI, JA3, JA4 (JA4 field requires Wireshark 4.2+)
tshark -r capture.pcapng -Y 'tls.handshake.type==1' -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3 -e tls.handshake.ja4

# TLS certificates: subject and issuer (look for subject==issuer → self-signed)
tshark -r capture.pcapng -Y 'tls.handshake.type==11' -T fields -e ip.src -e x509sat.printableString -e x509sat.uTF8String

# SMB2 file names and tree connects (lateral movement / staging)
tshark -r capture.pcapng -Y 'smb2.cmd==5 || smb2.cmd==3' -T fields -e ip.src -e ip.dst -e smb2.tree -e smb2.filename

# Kerberos and NTLM usernames (who authenticated where)
tshark -r capture.pcapng -Y 'kerberos.CNameString || ntlmssp.auth.username' -T fields -e ip.src -e ip.dst -e kerberos.CNameString -e ntlmssp.auth.username -e ntlmssp.auth.domain

# Cleartext credential protocols present? (report exposure only)
tshark -r capture.pcapng -Y 'ftp.request.command=="USER" || http.authorization || telnet || pop.request.command=="USER" || imap.request contains "LOGIN" || snmp.community' -T fields -e ip.src -e ip.dst -e _ws.col.Protocol

# ICMP with large payloads (tunneling)
tshark -r capture.pcapng -Y 'icmp && data.len > 64' -T fields -e ip.src -e ip.dst -e data.len | sort | uniq -c | sort -rn
```

## 5. Beacon timing from a pcap
```bash
tshark -r capture.pcapng -Y 'ip.dst==203.0.113.7 && tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e frame.time_epoch \
 | awk 'NR>1{d=$1-p; s+=d; ss+=d*d; n++} {p=$1} END{m=s/n; sd=sqrt(ss/n-m*m); printf "n=%d mean=%.1fs sd=%.1fs cv=%.2f\n", n, m, sd, sd/m}'
```

## 6. Carving objects (quarantine only, never open)
```bash
mkdir -m 700 quarantine
tshark -r capture.pcapng --export-objects http,quarantine/ --export-objects smb,quarantine/ -q
# Zeek alternative: zeek -C -r capture.pcapng frameworks/files/extract-all-files  (writes to extract_files/)
cd quarantine && sha256sum * > ../carved.sha256 && file * > ../carved.filetype
chmod -R a-x .
```
Hand `carved.sha256` to `ioc-enrichment`. Submitting a non-public file to a sandbox is tier E: ask first.

## 7. Decrypting TLS (only with authorization)
If the organization provides an SSLKEYLOGFILE for an authorized capture:
`tshark -r capture.pcapng -o tls.keylog_file:keys.log -Y http -T fields -e http.request.uri`.
Treat the key log as a secret; never attach it to tickets.
