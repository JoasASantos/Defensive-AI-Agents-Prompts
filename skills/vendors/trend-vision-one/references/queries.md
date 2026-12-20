# Trend Vision One Search cookbook

Run in the console (XDR Threat Investigation > Search), through MCP (`search_*_activities_list`, `query` argument)
or the script (`trend_vision_one_api.py search <source> '<query>' --since 7d`). Field lists below are from the
official MCP server's tool descriptions (2026-12); check them in the console's field picker for your sensors.

## Syntax essentials

- `field:value`; values with spaces or special characters in double quotes: `endpointHostName:"WS 01"`.
- Boolean `and`, `or`, `not`, grouping with `( )`. Wildcard `*` (e.g. `clientDisplayName:*`).
- Each field is **partial match** (substring) or **full match** (exact): hashes, ports, PIDs and `eventId` are full match.
- Time range is not part of the query: use `startDateTime` / `endDateTime` (default last 24 h).
- `mode=countOnly` returns only the count (cheap prevalence checks); `select=` limits returned fields; `top` ∈ 50/100/500/1000/5000.
- Data sources (`source` in the script): `endpoint`, `network`, `email`, `detections`, `identity`, `cloud`, `container`, `mobile`.
- `eventId` / `eventSubId` numeric values per event type (process, file, network, registry...): `TODO-verify` in the
  Vision One "Endpoint activity data" field reference before filtering on them.

## Endpoint activity (`endpoint`)
Main fields: `endpointHostName`, `endpointGuid`, `endpointIp`, `logonUser`, `processCmd`, `processFilePath`,
`processFileHashSha256`, `processPid`, `parentCmd`, `parentFilePath`, `parentPid`, `objectCmd`, `objectFilePath`,
`objectFileHashSha256`, `objectPid`, `objectIp`, `objectPort`, `objectRegistryKeyHandle`, `objectRegistryValue`,
`objectRegistryData`, `objectSigner`, `objectSignerValid`, `objectUser`, `src`, `dst`, `dpt`, `request`, `eventId`, `eventSubId`.

1. **Process tree around a PID (edr.process_tree)**: children, then parent.
   ```
   endpointHostName:"WS-0142" and (parentPid:4312 or processPid:4312)
   ```
   Repeat with each child `objectPid` / `processPid`. Anchor on host + PID + time window (PIDs are reused).

2. **Office spawning script hosts (T1566, T1204)**
   ```
   (parentFilePath:"winword.exe" or parentFilePath:"excel.exe" or parentFilePath:"outlook.exe") and (processFilePath:"powershell.exe" or processFilePath:"cmd.exe" or processFilePath:"mshta.exe" or processFilePath:"wscript.exe")
   ```

3. **Encoded PowerShell (T1059.001, T1027)**
   ```
   processFilePath:"powershell.exe" and (processCmd:"-enc" or processCmd:"-EncodedCommand" or processCmd:"FromBase64String")
   ```

4. **Hash prevalence (edr.file_prevalence)**: run with `mode=countOnly`, then default mode with `select=endpointHostName`.
   ```
   objectFileHashSha256:<sha256> or processFileHashSha256:<sha256>
   ```

5. **LOLBins making network connections (T1218)**
   ```
   (processFilePath:"rundll32.exe" or processFilePath:"regsvr32.exe" or processFilePath:"mshta.exe" or processFilePath:"certutil.exe") and dst:*
   ```

6. **Run-key persistence (T1547.001)**
   ```
   objectRegistryKeyHandle:"CurrentVersion\Run" and endpointHostName:"WS-0142"
   ```

7. **Shadow copy deletion and recovery tampering (T1490)**
   ```
   processCmd:"delete shadows" or processCmd:"shadowcopy delete" or processCmd:"bcdedit" or processCmd:"wbadmin delete"
   ```

8. **Connections to a suspect IP from any endpoint (scope)**
   ```
   dst:"203.0.113.50" or objectIp:"203.0.113.50"
   ```

## Network activity (`network`)
Main fields: `src`, `dst`, `dpt`, `spt`, `request`, `requestBase`, `hostName`, `principalName`, `app`, `act`,
`fileName`, `fileHash`, `fileHashSha256`, `malName`, `ruleName`, `clientIp`, `serverIp`, `httpReferer`, `respCode`.

9. **Downloads of executables from the web**
   ```
   request:".exe" and act:"allow"
   ```
   (`act` values per product: TODO-verify.)

10. **Traffic to a newly seen domain**
    ```
    request:"suspicious-domain.example" or hostName:"suspicious-domain.example"
    ```

## Detections (`detections`)
Main fields: `endpointHostName`, `endpointGUID`, `fileName`, `filePath`, `fileHash`, `src`, `dst`, `dpt`, `spt`,
`request`, `objectFileName`, `attachmentFileName`, `attachmentFileHash`, `userDomain`.

11. **All detections for a host** – `endpointHostName:"WS-0142"`
12. **Detections of an attachment hash** – `attachmentFileHash:<sha1-or-sha256>`

## Email activity (`email`)
Main fields: `mailMsgSubject`, `mailFromAddresses`, `mailToAddresses`, `mailSenderIp`, `mailMsgId`, `msgUuid`,
`mailDirection`, `attachmentFileName`, `attachmentSha256`, `mailUrlsRealLink`, `mailUrlsVisibleLink`.

13. **Phishing scope: all recipients of a sender or URL**
    ```
    mailFromAddresses:"billing@lookalike.example" or mailUrlsRealLink:"lookalike.example"
    ```

## Identity activity (`identity`)
Main fields: `userId`, `userDisplayName`, `ipAddress`, `locationCountry`, `clientApp`, `clientOS`, `status`,
`statusReason`, `eventName`, `idpName`, `initiatedByUserDisplayName`, `targetResourceDisplayName`.

14. **Failed then successful sign-ins for a user from abroad**
    ```
    userDisplayName:"Jane Doe" and not locationCountry:"BR"
    ```

## Cloud activity (`cloud`)
Main fields (CloudTrail): `eventName`, `eventSource`, `sourceIPAddress`, `userIdentity`, `userAgent`, `requestParameters`.

15. **Access key creation and trail tampering (T1098.001, T1562.008)**
    ```
    eventName:"CreateAccessKey" or eventName:"StopLogging" or eventName:"DeleteTrail"
    ```
