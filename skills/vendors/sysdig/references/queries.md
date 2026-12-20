# Sysdig Secure query cookbook

Two languages:
- **Events filter DSL**: used by `list_runtime_events` / `count_runtime_events` / `runtime_events_timeseries`
  (`filter_expr`) and by the Secure Events API `filter` parameter. Operators `=`, `!=`, `in`, `contains`,
  `starts with`, `exists`, combined with `and` / `or` / `not`. Values are double-quoted strings.
  Severity is a string code: `"0"`–`"3"` high, `"4"`–`"5"` medium, `"6"` low, `"7"` info.
- **SysQL**: graph queries over inventory, vulnerabilities, posture and identity (`run_sysql`). Entity and
  relationship names change between releases: generate with `generate_sysql` ("natural language question")
  or check the SysQL schema in the console before running. Examples below marked *(validate)*.

Before filtering on names, enumerate real values: `discover_runtime_event_field_values` with
`field = ruleName | kubernetes.cluster.name | container.image.repo | host.hostName` over the window.

Rule names below are **Falco / Sysdig managed rule names** at the time of writing; check the exact names in your
tenant (Policies > Rules) because managed policies get renamed.

Direct API calls do not add the MCP server's noise filter. To keep runtime signal only, prefix with:
`not originator in ("benchmarks","compliance","cloudsec","scanning","hostscanning") and ...`

## Events filter queries

| # | Question | Filter |
|---|---|---|
| 1 | All high-severity runtime detections (triage queue) | `severity in ("0","1","2","3")` |
| 2 | Interactive shells in containers (T1609, T1059.004) | `ruleName in ("Terminal shell in container","Redirect STDOUT/STDIN to Network Connection in Container")` |
| 3 | Everything on one workload | `kubernetes.cluster.name = "prod" and kubernetes.namespace.name = "payments" and kubernetes.pod.name starts with "api-"` (namespace/pod keys: TODO-verify with discover; documented keys include cluster name) |
| 4 | One image across the fleet (scope a compromised image) | `container.image.repo = "registry.example/app" and container.image.tag = "1.4.2"` |
| 5 | Drift: new binaries executed in containers (T1105, T1610) | `ruleName contains "Drop and execute new binary"` |
| 6 | Credential access inside containers (T1552) | `ruleName contains "Read sensitive file"` |
| 7 | Container → Kubernetes API from a pod (T1613 discovery) | `ruleName contains "Contact K8S API Server From Container"` |
| 8 | Privileged / escape-prone launches (T1611) | `ruleName contains "Privileged" or ruleName contains "Mount"` |
| 9 | Crypto-mining and other ML detections (T1496) | `engine = "machineLearning"` or `category = "machine-learning"` |
| 10 | AWS CloudTrail detections for one account (T1078.004) | `aws.accountId = "123456789012" and originator in ("awsCloudConnector")` *(check originator values with discover)* |
| 11 | Okta / AWS ML anomalous logins | `source in ("agentless-okta-ml","agentless-aws-ml")` |
| 12 | Hosts (not containers) with high-severity events | `severity in ("0","1","2","3") and host.hostName exists and not container.image.repo exists` *(validate)* |

Counting and trending (MCP): `count_runtime_events` with query 1 over 168 h for a weekly baseline;
`runtime_events_timeseries` with `field = ruleName` to see which rule spiked and when.

## SysQL queries *(validate with `generate_sysql` first)*

| # | Question | Draft SysQL |
|---|---|---|
| 13 | Running workloads with critical exploitable vulnerabilities | `MATCH KubeWorkload AFFECTED_BY Vulnerability WHERE Vulnerability.severity = 'Critical' AND Vulnerability.exploitable = true RETURN DISTINCT KubeWorkload, Vulnerability LIMIT 100;` |
| 14 | Internet-exposed cloud resources with critical posture findings | Ask `generate_sysql`: "cloud resources exposed to the internet that fail critical posture controls" |
| 15 | Identities with admin permissions not used in 90 days | Prefer `list_identity_findings_by_identity_check` (check `Administrative Permissions`, `Inactive Identity`) |

## Vulnerability filters (runtime scan results API / `list_runtime_scan_results`)
- Fields: any key of `scope` plus `freeText` and `hasRunningVulns`. Example:
  `kubernetes.cluster.name="production" and hasRunningVulns="true"`, sort `runningVulnTotalBySeverity desc`.
- Findings endpoints (`list_vulnerability_findings*`): `severity_in=critical,high`, `hasFix=true`,
  `hasExploit=true`, `hasException=false` (defaults in the MCP server).
