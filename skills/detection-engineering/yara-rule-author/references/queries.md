# Query Pack: Scoping YARA Hunts and Following Up on Hits

Field and table names are examples. **Validate against your local schema** before use.

## 1. Where have files with these hashes been seen? (sample prevalence / hit follow-up)

KQL (Defender XDR)
```kql
let hashes = dynamic(["<sha256_1>", "<sha256_2>"]);
DeviceFileEvents
| where Timestamp > ago(30d) and SHA256 in (hashes)
| summarize first=min(Timestamp), last=max(Timestamp), hosts=dcount(DeviceName),
            paths=make_set(FolderPath, 20) by SHA256, FileName
```

SPL (Sysmon 11/15/29 or EDR file events)
```spl
index=* (sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode IN (1,11,29)) earliest=-30d
| search Hashes="*SHA256=<sha256_1>*" OR Hashes="*SHA256=<sha256_2>*"
| stats min(_time) AS first max(_time) AS last dc(host) AS hosts values(TargetFilename) AS paths values(Image) AS images
```

ES|QL
```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND (file.hash.sha256 IN ("<sha256_1>", "<sha256_2>") OR process.hash.sha256 IN ("<sha256_1>", "<sha256_2>"))
| STATS first = MIN(@timestamp), last = MAX(@timestamp), hosts = COUNT_DISTINCT(host.name) BY file.path, process.executable
```

## 2. Webshell scoping: script files written into web roots by the web server process

KQL
```kql
DeviceFileEvents
| where Timestamp > ago(30d) and ActionType in ("FileCreated", "FileModified")
| where FileName matches regex @"(?i)\.(php|phtml|jsp|jspx|asp|aspx|ashx|asmx|cfm)$"
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd", "nginx", "php-fpm", "java", "tomcat9.exe", "httpd.exe", "php-cgi.exe")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine
```

SPL
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 earliest=-30d
| regex TargetFilename="(?i)\.(php|phtml|jsp|jspx|asp|aspx|ashx|asmx)$"
| search Image IN ("*\\w3wp.exe", "*\\httpd.exe", "*\\php-cgi.exe", "*\\tomcat*.exe", "*\\java.exe")
| table _time host Image TargetFilename
```

ES|QL
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 30 days AND event.action IN ("creation", "modification")
  AND file.extension IN ("php", "phtml", "jsp", "jspx", "asp", "aspx", "ashx", "asmx")
  AND process.name IN ("w3wp.exe", "httpd", "nginx", "php-fpm", "java", "php-cgi.exe")
| KEEP @timestamp, host.name, file.path, process.name, process.command_line
```

## 3. Memory-hunt target selection: processes loading unsigned DLLs from user-writable paths

KQL
```kql
DeviceImageLoadEvents
| where Timestamp > ago(7d)
| where FolderPath has_any (@"\AppData\", @"\Temp\", @"\ProgramData\", @"\Users\Public\")
| join kind=leftouter (DeviceFileCertificateInfo | project SHA1, IsSigned) on SHA1
| where isempty(IsSigned) or IsSigned == false
| summarize dlls=make_set(FolderPath, 10), hosts=dcount(DeviceName) by InitiatingProcessFileName
| order by hosts asc
```

SPL (Sysmon 7)
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=7 Signed="false" earliest=-7d
| regex ImageLoaded="(?i)\\\\(AppData|Temp|ProgramData|Users\\\\Public)\\\\"
| stats dc(host) AS hosts values(ImageLoaded) AS dlls BY Image
| sort hosts
```

ES|QL
```esql
FROM logs-endpoint.events.library-*
| WHERE @timestamp > NOW() - 7 days AND dll.code_signature.trusted != true
  AND (dll.path LIKE "*\\AppData\\*" OR dll.path LIKE "*\\Temp\\*" OR dll.path LIKE "*\\ProgramData\\*")
| STATS hosts = COUNT_DISTINCT(host.name), dlls = VALUES(dll.path) BY process.name
| SORT hosts ASC
```

## 4. osquery (live, per host) — YARA via the osquery `yara` table

```sql
SELECT path, matches, count FROM yara
WHERE path LIKE 'C:\Users\%\AppData\Local\Temp\%%'
  AND sigfile = 'C:\ProgramData\osquery\rules\fooloader.yar';
```
