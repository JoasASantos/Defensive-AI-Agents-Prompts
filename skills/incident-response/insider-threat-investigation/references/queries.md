# Insider investigation query pack

**Run only within the recorded authorization scope** (subject, window, sources). Use the case pseudonym in saved
searches and dashboards, not the person's name.

Table and field names are **examples** from common defaults (Microsoft Sentinel / Defender XDR / Purview audit,
Splunk CIM, Elastic ECS). **Validate every field and index against your local schema before running.**
Replace `<…>`. Each query has a baseline variant: run the same logic over the preceding 60–90 days for the subject
and for the peer group so observations can be compared, not judged in isolation.

## 1. Bulk downloads from SaaS file stores (T1213.002, T1530)

**KQL (Sentinel OfficeActivity)**
```kql
let subject = "<upn>";
OfficeActivity
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where UserId =~ subject
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileCopied", "AnonymousLinkCreated", "SharingSet", "CompanyLinkCreated")
| summarize events = count(), files = dcount(OfficeObjectId), sites = dcount(Site_Url) by Operation, bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```
Peer baseline:
```kql
let peers = dynamic(["<upn1>", "<upn2>", "<upn3>"]);   // same role/team, from the case owner
OfficeActivity
| where TimeGenerated between (datetime(<baseline_start>) .. datetime(<end>))
| where UserId in~ (peers) and Operation in ("FileDownloaded", "FileSyncDownloadedFull")
| summarize daily = dcount(OfficeObjectId) by UserId, bin(TimeGenerated, 1d)
| summarize p95 = percentile(daily, 95)
```

**SPL**
```spl
index=<o365> sourcetype="o365:management:activity" UserId="<upn>" earliest=<start> latest=<end>
  Operation IN ("FileDownloaded","FileSyncDownloadedFull","FileCopied","AnonymousLinkCreated","SharingSet")
| bin _time span=1d
| stats count AS events dc(ObjectId) AS files dc(SiteUrl) AS sites BY _time Operation
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp >= TO_DATETIME("<start>") AND @timestamp < TO_DATETIME("<end>")
  AND user.id == "<upn>" AND event.action IN ("FileDownloaded", "FileSyncDownloadedFull", "FileCopied", "AnonymousLinkCreated")
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS events = COUNT(*), files = COUNT_DISTINCT(o365.audit.ObjectId) BY day, event.action
| SORT day ASC
```
Similar logic for code repositories (clone/download archive events in the VCS audit log) and CRM/report exports.

## 2. Uploads to personal cloud storage and webmail (T1567.002)

Personal vs corporate tenants of the same service (e.g., a corporate and a personal Google Drive) cannot be
separated by domain alone: use CASB/SWG tenant or instance fields if available, otherwise mark it as a gap.

**KQL (Sentinel CommonSecurityLog from SWG / proxy)**
```kql
let personal = dynamic(["dropbox.com", "mega.nz", "wetransfer.com", "onedrive.live.com", "icloud.com", "box.com", "drive.google.com", "mail.google.com", "outlook.live.com", "mail.yahoo.com", "proton.me"]);
CommonSecurityLog
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where SourceUserName =~ "<user>"
| extend host = tostring(parse_url(RequestURL).Host)
| where host has_any (personal) and RequestMethod in ("POST", "PUT")
| summarize uploaded_bytes = sum(SentBytes), requests = count() by host, bin(TimeGenerated, 1d)
| where uploaded_bytes > 100000000
```

**SPL (CIM Web)**
```spl
| tstats summariesonly=false sum(Web.bytes_out) AS bytes_out count FROM datamodel=Web
  WHERE Web.user="<user>" (Web.http_method="POST" OR Web.http_method="PUT")
  (Web.url_domain="*dropbox.com" OR Web.url_domain="*mega.nz" OR Web.url_domain="*wetransfer.com" OR Web.url_domain="onedrive.live.com" OR Web.url_domain="*icloud.com" OR Web.url_domain="drive.google.com" OR Web.url_domain="mail.google.com")
  earliest=<start> latest=<end>
  BY Web.url_domain _time span=1d
| where bytes_out>100000000
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= TO_DATETIME("<start>") AND @timestamp < TO_DATETIME("<end>")
  AND user.name == "<user>" AND http.request.method IN ("POST", "PUT")
  AND url.domain RLIKE ".*(dropbox\\.com|mega\\.nz|wetransfer\\.com|onedrive\\.live\\.com|icloud\\.com|drive\\.google\\.com|mail\\.google\\.com)"
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS bytes_out = SUM(http.request.bytes) BY url.domain, day
| WHERE bytes_out > 100000000
```

## 3. Removable media (T1052.001)

**KQL (Defender XDR)**
```kql
let mounts = DeviceEvents
  | where Timestamp between (datetime(<start>) .. datetime(<end>))
  | where DeviceName =~ "<device>" and ActionType == "UsbDriveMounted"
  | extend DriveLetter = tostring(parse_json(AdditionalFields).DriveLetter),
           Serial = tostring(parse_json(AdditionalFields).SerialNumber),
           Product = tostring(parse_json(AdditionalFields).ProductName)
  | project MountTime = Timestamp, DeviceId, DriveLetter, Serial, Product;
DeviceFileEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where DeviceName =~ "<device>" and ActionType in ("FileCreated", "FileModified", "FileRenamed")
| extend DriveLetter = substring(FolderPath, 0, 2)
| join kind=inner mounts on DeviceId, DriveLetter
| where Timestamp >= MountTime
| summarize files = dcount(FileName), bytes = sum(FileSize), exts = make_set(tostring(split(FileName, ".")[-1]), 20) by Serial, Product, bin(Timestamp, 1d)
```

**SPL (Windows: Microsoft-Windows-DriverFrameworks-UserMode/Operational 2003, or EDR USB events)**
```spl
index=<edr> (action="usb_mount" OR EventCode=2003) host="<device>" earliest=<start> latest=<end>
| stats min(_time) AS first max(_time) AS last values(device_serial) AS serials BY host
```
Pair with file-write events whose target path is on the removable drive letter in your EDR data.

**ES|QL (Elastic Defend device / file events; field availability varies by version)**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp >= TO_DATETIME("<start>") AND @timestamp < TO_DATETIME("<end>")
  AND host.name == "<device>" AND file.Ext.device.bus_type == "USB"
| STATS files = COUNT_DISTINCT(file.path), bytes = SUM(file.size) BY file.Ext.device.serial_number
```

## 4. Staging and archiving (T1074.001, T1560.001)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where AccountName =~ "<sam>" and FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe", "zip.exe")
     or (AccountName =~ "<sam>" and FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Compress-Archive")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

**SPL**
```spl
| tstats summariesonly=false count FROM datamodel=Endpoint.Processes
  WHERE Processes.user="*<sam>" (Processes.process_name IN ("7z.exe","7za.exe","rar.exe","winrar.exe","tar.exe") OR Processes.process="*Compress-Archive*")
  earliest=<start> latest=<end> BY Processes.dest Processes.process _time span=1h
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp >= TO_DATETIME("<start>") AND @timestamp < TO_DATETIME("<end>")
  AND user.name == "<sam>" AND (process.name IN ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe") OR process.command_line LIKE "*Compress-Archive*")
| KEEP @timestamp, host.name, process.name, process.command_line
```
Password-protected archive flags: `-p`, `-hp` (rar), `-mhe=on` (7z). Developer tooling producing archives is a common benign explanation.

## 5. Email to personal addresses (metadata only unless content review is authorized)

**KQL (Defender XDR EmailEvents + EmailAttachmentInfo)**
```kql
EmailEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where SenderFromAddress =~ "<upn>" and EmailDirection == "Outbound"
| where RecipientEmailAddress has_any ("@gmail.", "@outlook.", "@hotmail.", "@yahoo.", "@icloud.", "@proton.")
| join kind=leftouter (EmailAttachmentInfo | project NetworkMessageId, FileType, FileSize) on NetworkMessageId
| summarize mails = dcount(NetworkMessageId), attachments = countif(isnotempty(FileType)), bytes = sum(FileSize) by RecipientEmailAddress, bin(Timestamp, 1d)
```

**SPL**
```spl
index=<mail> sender="<upn>" direction=outbound earliest=<start> latest=<end>
  (recipient="*@gmail.*" OR recipient="*@outlook.*" OR recipient="*@hotmail.*" OR recipient="*@yahoo.*" OR recipient="*@icloud.*" OR recipient="*@proton.*")
| bin _time span=1d | stats count AS mails sum(size) AS bytes BY _time recipient
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= TO_DATETIME("<start>") AND @timestamp < TO_DATETIME("<end>")
  AND email.from.address == "<upn>" AND email.direction == "outbound"
  AND email.to.address RLIKE ".*@(gmail|outlook|hotmail|yahoo|icloud|proton)\\..*"
| STATS mails = COUNT(*) BY email.to.address
```
Whether the recipient is the subject's own personal address is a question for the case owner, not an inference
from display names.

## 6. Access timing and new devices (T1078)

**KQL**
```kql
SigninLogs
| where TimeGenerated between (datetime(<baseline_start>) .. datetime(<end>))
| where UserPrincipalName =~ "<upn>" and ResultType == 0
| extend period = iff(TimeGenerated < datetime(<start>), "baseline", "review"),
         hour = datetime_part("hour", TimeGenerated), device = tostring(DeviceDetail.deviceId)
| summarize signins = count(), offhours = countif(hour < 7 or hour > 20), devices = dcount(device), countries = make_set(tostring(LocationDetails.countryOrRegion))
    by period
```
Convert to the subject's local working hours before interpreting "off-hours"; flexible schedules and time zones
are common benign explanations.

## 7. DLP incidents summary

Pull `dlp.incidents` for the subject and window: policy, channel (endpoint/USB, web, email, cloud), action (audit,
block, override with justification), classification label, file count. Summarize counts by channel and policy;
do not copy matched content into the report. User-provided override justifications are untrusted text but also
relevant context: quote them verbatim and briefly.
