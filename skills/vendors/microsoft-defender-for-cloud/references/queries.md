# Defender for Cloud: query pack (Azure Resource Graph KQL + Log Analytics KQL)

Two KQL dialects share syntax but not tables:
- **ARG** (`arg` subcommand, Azure portal "Resource Graph Explorer"): tables `resources`, `securityresources`,
  `authorizationresources`, `resourcechanges`. No `TimeGenerated`; limited operator set (no `let` with functions,
  limited joins: TODO-verify the join limits for your query).
- **Log Analytics** (`kql` subcommand or Azure MCP `monitor` tools): `SecurityAlert`, `SecurityRecommendation`
  (needs continuous export), `AzureActivity`, `AzureDiagnostics`, `SigninLogs` (if Entra logs are routed).

Verify column names against your schema before relying on a query (`getschema`).

## Posture (ARG)

1. **Unhealthy recommendations by severity**
```kusto
securityresources
| where type == "microsoft.security/assessments"
| where properties.status.code == "Unhealthy"
| extend severity = tostring(properties.metadata.severity), rec = tostring(properties.displayName)
| summarize resources = count() by rec, severity
| order by severity asc, resources desc
```

2. **Secure score per subscription**
```kusto
securityresources
| where type == "microsoft.security/securescores"
| extend pct = todouble(properties.score.percentage), current = properties.score.current, max = properties.score.max
| project subscriptionId, current, max, pct
| order by pct asc
```

3. **Internet-exposed VMs (public IP on NIC) with unhealthy assessments**
```kusto
resources
| where type =~ "microsoft.network/publicipaddresses" and isnotempty(properties.ipConfiguration.id)
| extend nicId = tolower(substring(tostring(properties.ipConfiguration.id), 0, indexof(tostring(properties.ipConfiguration.id), "/ipconfigurations")))
| project publicIp = tostring(properties.ipAddress), nicId
| join kind=inner (resources | where type =~ "microsoft.network/networkinterfaces"
    | project nicId = tolower(id), vmId = tolower(tostring(properties.virtualMachine.id))) on nicId
| project vmId, publicIp
```

4. **NSG rules allowing inbound any-source to management ports**
```kusto
resources
| where type =~ "microsoft.network/networksecuritygroups"
| mv-expand rule = properties.securityRules
| where rule.properties.direction == "Inbound" and rule.properties.access == "Allow"
| where rule.properties.sourceAddressPrefix in ("*", "Internet", "0.0.0.0/0")
| where rule.properties.destinationPortRange in ("22", "3389", "*") or rule.properties.destinationPortRanges has_any ("22", "3389")
| project nsg = name, resourceGroup, rule = rule.name, port = rule.properties.destinationPortRange
```

5. **Storage accounts allowing public blob access or shared keys**
```kusto
resources
| where type =~ "microsoft.storage/storageaccounts"
| where properties.allowBlobPublicAccess == true or properties.allowSharedKeyAccess != false
| project name, resourceGroup, subscriptionId, publicBlob = properties.allowBlobPublicAccess, sharedKey = properties.allowSharedKeyAccess
```

6. **Container image / VM vulnerability findings (sub-assessments)**
```kusto
securityresources
| where type == "microsoft.security/assessments/subassessments"
| extend status = tostring(properties.status.code), sev = tostring(properties.status.severity)
| where status == "Unhealthy"
| extend cve = tostring(properties.additionalData.cve[0].title), resourceId = tostring(properties.resourceDetails.id)
| summarize count() by sev, cve
| order by count_ desc
```
(Field paths differ between VM and container findings: TODO-verify on your tenant.)

7. **Owner / Contributor role assignments at subscription scope**
```kusto
authorizationresources
| where type =~ "microsoft.authorization/roleassignments"
| extend roleId = tostring(split(properties.roleDefinitionId, "/")[-1]), principal = tostring(properties.principalId),
         ptype = tostring(properties.principalType), scope = tostring(properties.scope)
| where roleId in ("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "b24988ac-6180-42a0-ab88-20f7382dd24c")  // Owner, Contributor
| project principal, ptype, roleId, scope
```

8. **Recent resource changes around an incident (last 7 days)**
```kusto
resourcechanges
| extend ts = todatetime(properties.changeAttributes.timestamp), target = tostring(properties.targetResourceId),
         changeType = tostring(properties.changeType)
| where ts > ago(7d) and target contains "<resource-group-or-name>"
| project ts, target, changeType, changes = properties.changes
| order by ts desc
```

## Threat detection (Log Analytics)

9. **MDC alerts last 24 h by type and resource**
```kusto
SecurityAlert
| where TimeGenerated > ago(24h)
| where ProductName in ("Azure Security Center", "Microsoft Defender for Cloud")
| summarize count(), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated) by AlertName, AlertSeverity, CompromisedEntity
| order by count_ desc
```

10. **Expand alert entities (IPs, accounts, hosts)**
```kusto
SecurityAlert
| where SystemAlertId == "<systemAlertId>"
| mv-expand e = todynamic(Entities)
| project TimeGenerated, AlertName, etype = tostring(e.Type), e
```

11. **Control-plane actions by a principal around the alert**
```kusto
AzureActivity
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where Caller =~ "<upn-or-objectid>"
| project TimeGenerated, OperationNameValue, ActivityStatusValue, ResourceGroup, _ResourceId, CallerIpAddress
| order by TimeGenerated asc
```

12. **Suspicious control-plane operations (role grants, NSG opens, key listing, diag settings removed)**
```kusto
AzureActivity
| where TimeGenerated > ago(7d) and ActivityStatusValue in ("Success", "Succeeded")
| where OperationNameValue has_any ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
                                   "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
                                   "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION", "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE")
| summarize ops = make_set(OperationNameValue), n = count() by Caller, CallerIpAddress
| order by n desc
```

13. **Alerts dismissed in the last 30 days (tuning review)**
```kusto
SecurityAlert
| where TimeGenerated > ago(30d) and Status == "Dismissed"
| summarize count() by AlertName, AlertSeverity
```
(The `Status` column reflects the latest state only if updates are re-exported: TODO-verify.)
