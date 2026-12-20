# Cloud resource quarantine: verification queries

> **Validate field names** against your schema before running: flow-log and audit connectors differ by
> version (Sentinel AWS/Azure connectors, Splunk Add-on for AWS/Azure/GCP, Elastic integrations). Replace
> `<RESOURCE_IP>`, `<ENI_ID>`, `<INSTANCE_ID>`, `<ROLE_NAME>`, `<T0>` (quarantine time UTC), `<FORENSIC_CIDR>`.

## 1. Flows after quarantine (expect none, except the forensic exception)

**KQL (Sentinel AWSVPCFlow; Azure NTANetAnalytics similar)**
```kql
AWSVPCFlow
| where TimeGenerated > datetime(<T0>)
| where SrcAddr == "<RESOURCE_IP>" or DstAddr == "<RESOURCE_IP>"
| where Action == "ACCEPT"
| where not(ipv4_is_in_range(SrcAddr, "<FORENSIC_CIDR>") or ipv4_is_in_range(DstAddr, "<FORENSIC_CIDR>"))
| summarize Flows=count(), Bytes=sum(Bytes) by SrcAddr, DstAddr, DstPort
```

**SPL**
```spl
index=aws sourcetype=aws:cloudwatchlogs:vpcflow earliest="<T0>" (src_ip="<RESOURCE_IP>" OR dest_ip="<RESOURCE_IP>") action=ACCEPT
| where NOT (cidrmatch("<FORENSIC_CIDR>", src_ip) OR cidrmatch("<FORENSIC_CIDR>", dest_ip))
| stats count sum(bytes) as bytes by src_ip dest_ip dest_port
```

**ES|QL**
```esql
FROM logs-aws.vpcflow-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE source.ip == "<RESOURCE_IP>" OR destination.ip == "<RESOURCE_IP>"
| WHERE event.outcome == "success" OR aws.vpcflow.action == "ACCEPT"
| WHERE NOT CIDR_MATCH(source.ip, "<FORENSIC_CIDR>") AND NOT CIDR_MATCH(destination.ip, "<FORENSIC_CIDR>")
| STATS flows = COUNT(*), bytes = SUM(network.bytes) BY source.ip, destination.ip, destination.port
```

## 2. API calls with the instance role after quarantine (expect only failures)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > datetime(<T0>)
| where UserIdentityArn has "assumed-role/<ROLE_NAME>/<INSTANCE_ID>"
| summarize Calls=count() by Outcome=iff(isempty(ErrorCode), "SUCCESS", ErrorCode), SourceIpAddress, EventName
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail earliest="<T0>" userIdentity.arn="*assumed-role/<ROLE_NAME>/<INSTANCE_ID>"
| eval outcome=coalesce(errorCode,"SUCCESS") | stats count by outcome sourceIPAddress eventName
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE aws.cloudtrail.user_identity.arn LIKE "*assumed-role/<ROLE_NAME>/<INSTANCE_ID>"
| STATS calls = COUNT(*) BY aws.cloudtrail.error_code, source.ip, event.action
```
A successful call from an IP that is **not** the instance's IP means the IMDS credentials were stolen and used
elsewhere: apply the session-cutoff deny (`cloud-key-revocation-action`) immediately.

## 3. Configuration changes on the resource after quarantine (tampering check)
Filter audit logs for `ModifyInstanceAttribute`, `AuthorizeSecurityGroup*`, `AssociateIamInstanceProfile`
(AWS); `Microsoft.Network/networkSecurityGroups/write`, `Microsoft.Compute/virtualMachines/write` (Azure);
`compute.instances.setServiceAccount`, `compute.firewalls.*` (GCP), with the resource ID, after `<T0>`, by
any principal other than the IR role.
