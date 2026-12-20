# Capability Contract

Skills in this repository never call a vendor API by name. They ask for **abstract capabilities**
(`edr.process_tree`, `idp.signin_logs`, `siem.search`, ...). Your agent runtime maps each capability to
whatever you actually run: an MCP server, a CLI, a REST call, a SOAR action, or a human who pastes data.

This is what makes every skill pluggable across CrowdStrike, SentinelOne, Defender, Elastic, Splunk,
Sentinel, Chronicle/SecOps, QRadar, Wazuh, Palo Alto, Fortinet, Cloudflare, Okta, Entra ID, Purview,
Netskope, Wiz, Prisma, and so on.

## How an agent resolves a capability

1. **Look for a tool** whose purpose matches the capability (for example, an MCP tool `crowdstrike_get_process_tree`
   satisfies `edr.process_tree`). If `capabilities.yaml` exists (see below), use its explicit mapping.
2. **If no tool exists, degrade gracefully:** generate the exact query or console steps for the user's
   platform (see each skill's `references/queries.md`), ask the user to run them and paste the output, and go on.
3. **Never invent results.** If data could not be retrieved, say so and lower the confidence.

## Action tiers (guardrails)

| Tier | Meaning | Rule |
|------|---------|------|
| `R` Read | Query and retrieve data | Allowed autonomously |
| `E` Enrich | Send indicators to third parties (TI lookups, sandbox) | Allowed for public IOCs. **Ask first** when the indicator or file could be sensitive (internal hostnames, documents, PII) |
| `C` Contain | Reversible state changes (isolate host, disable account, block IOC, revoke sessions) | **Requires explicit human approval** unless a written pre-approved playbook covers that exact action and scope |
| `D` Destructive | Hard to reverse (delete mail, wipe, reimage, delete cloud resources, rotate org-wide secrets) | **Always requires human approval**, a named approver and a recorded justification |

## Capability catalog

Capabilities marked `C` or `D` change state.

### SIEM / Data lake
| Capability | Tier | Description |
|---|---|---|
| `siem.search` | R | Run a query over a time range and return events |
| `siem.get_alert` | R | Fetch an alert or offense with its raw events |
| `siem.update_alert` | R* | Set status, verdict or assignee and add a comment (*state change on the alert only, allowed) |
| `siem.list_rules` | R | List detection rules with metadata |
| `siem.deploy_rule` | C | Create or modify a detection rule |

### EDR / XDR (endpoint)
| Capability | Tier | Description |
|---|---|---|
| `edr.get_alert` | R | Alert or detection with context |
| `edr.process_tree` | R | Ancestors and descendants of a process |
| `edr.host_info` | R | OS, owner, last seen, sensor state, criticality |
| `edr.search_telemetry` | R | Search process, file, network, registry and module events |
| `edr.file_prevalence` | R | How many hosts have seen a hash |
| `edr.collect_artifacts` | R | Live-response collection (files, triage packages, memory) |
| `edr.isolate_host` / `edr.release_host` | C | Network containment |
| `edr.kill_process` | C | Terminate a process |
| `edr.quarantine_file` | C | Quarantine a file |
| `edr.add_ioc_block` | C | Block a hash, domain or IP at the sensor |
| `edr.remediate_host` | D | Remove persistence, reimage or wipe |

### Identity (IdP, AD, PAM)
| Capability | Tier | Description |
|---|---|---|
| `idp.get_user` | R | Profile, groups, roles, MFA methods, manager, status |
| `idp.signin_logs` | R | Authentication events (IP, ASN, geo, device, client app, result, MFA) |
| `idp.audit_logs` | R | Directory changes (role grants, MFA registration, app consent) |
| `idp.list_privileged` | R | Members of privileged roles and groups |
| `idp.revoke_sessions` | C | Invalidate refresh tokens and sessions |
| `idp.disable_user` / `idp.enable_user` | C | Account state |
| `idp.reset_credentials` | C | Force password reset or MFA re-registration |
| `idp.remove_role` | C | Remove a role or group membership |

### Email
| Capability | Tier | Description |
|---|---|---|
| `email.get_message` | R | Full headers, body, attachments metadata, URLs |
| `email.search` | R | Find messages by sender, subject, URL, hash or recipient |
| `email.mailbox_rules` | R | Inbox rules, forwarding and delegates |
| `email.purge` | D | Remove messages from mailboxes |
| `email.block_sender` | C | Block a sender or domain |

### Network: firewall, proxy, NDR, DNS, WAF
| Capability | Tier | Description |
|---|---|---|
| `fw.get_rules` | R | Export the rulebase or policy |
| `fw.traffic_logs` | R | Session or flow logs |
| `fw.block_indicator` | C | Add an IP, domain or URL to a block list |
| `fw.change_rule` | C | Modify a rule |
| `proxy.logs` | R | Web proxy and SWG logs |
| `dns.logs` | R | Resolver or passive DNS logs |
| `ndr.flows` / `ndr.pcap` | R | Flow records (Zeek, NetFlow) and packet capture |
| `waf.events` | R | WAF or WAAP events with the matched rule |
| `waf.rules` | R | WAF configuration |
| `waf.block` / `waf.change_rule` | C | Block a client or change a rule |

### Cloud and SaaS
| Capability | Tier | Description |
|---|---|---|
| `cloud.audit_logs` | R | CloudTrail, Azure Activity, Entra and GCP Audit logs |
| `cloud.inventory` | R | Resources, tags, owners, exposure |
| `cloud.iam_policies` | R | Effective permissions and trust policies |
| `cspm.findings` | R | Posture findings (CSPM, CNAPP, CIEM) |
| `k8s.audit_logs` / `k8s.inventory` | R | Kubernetes audit logs and objects |
| `cloud.disable_key` / `cloud.quarantine_resource` | C | Deactivate an access key or apply a deny policy |
| `cloud.snapshot` | R* | Forensic snapshot (*creates a resource but changes nothing in production) |
| `cloud.delete_resource` | D | Delete a resource |

### Data protection
| Capability | Tier | Description |
|---|---|---|
| `dlp.incidents` | R | DLP incidents with policy, channel, matched content summary |
| `dlp.policies` | R | DLP policy definitions |
| `dlp.update_incident` | R* | Set status or add notes |

### Enrichment, intel, assets, vulnerabilities
| Capability | Tier | Description |
|---|---|---|
| `ti.lookup` | E | Reputation and context for an IP, domain, URL or hash |
| `ti.reports` | R | Internal or subscribed intelligence reports |
| `sandbox.submit` | E | Detonate a file or URL (**ask first** for non-public files) |
| `asset.lookup` | R | CMDB: owner, business unit, criticality, environment |
| `user.lookup` | R | HR context: department, manager, employment status, VIP flag |
| `vuln.findings` | R | Scanner findings per asset or CVE |
| `vuln.intel` | E | CVSS, EPSS, CISA KEV, exploit availability |

### Case management and communication
| Capability | Tier | Description |
|---|---|---|
| `case.search` / `case.get` | R | List and read cases (filters: status, severity, owner, time) |
| `case.create` / `case.update` / `case.comment` | R* | Ticketing (Jira, ServiceNow, TheHive, IRIS, XSOAR) |
| `notify.send` | R* | Chat or email notification to the team |
| `notify.page` | C | Page on-call (wakes people up: confirm severity first) |

### Extended capabilities (v1.1)

These came from the response-action, dashboard, AppSec, endpoint, OT, AI and GRC skills. Skills written
before v1.1 may still reach the same result through the closest core capability or manual mode.

**Reversal and restore** (every block or containment has an undo)
| Capability | Tier | Description |
|---|---|---|
| `fw.unblock_indicator` / `edr.remove_ioc_block` / `waf.unblock` / `email.unblock_sender` | C | Remove a block |
| `edr.restore_file` / `email.restore` | C | Restore a quarantined file or purged message |
| `cloud.release_resource` / `cloud.enable_key` / `idp.grant_role` | C | Undo quarantine, key disable or role removal |
| `fw.backup_config` | R* | Save the current config before a change |
| `fw.rollback_config` | C | Restore a saved config |

**Endpoint and identity response**
| Capability | Tier | Description |
|---|---|---|
| `edr.suspend_process` | C | Freeze a process (for a memory dump before killing it) |
| `edr.list_hosts` | R | Fleet sensor inventory: version, last seen, policy, isolation state |
| `edr.get_policies` / `edr.list_exclusions` | R | Prevention policies and AV/EDR exclusions |
| `edr.change_policy` / `edr.change_exclusion` | C | Change policy mode or an exclusion |
| `endpoint.config_assessment` | R | Hardening/baseline state (CIS, STIG, ASR) per host |
| `endpoint.apply_config` | C | Push a hardening setting |
| `endpoint.browser_extensions` | R | Installed browser extensions |
| `asset.software_inventory` | R | Installed software and versions per host |
| `idp.list_users` | R | Bulk directory snapshot with MFA state and last sign-in |
| `idp.remove_mfa_method` / `idp.disable_device` / `idp.revoke_app_consent` | C | Remove attacker-added MFA, disable a device, revoke OAuth consent |
| `saas.oauth_grants` | R | OAuth grants between SaaS apps |
| `saas.revoke_sessions` | C | Revoke sessions in SaaS apps outside the IdP |

**Network, DNS and email**
| Capability | Tier | Description |
|---|---|---|
| `dns.lookup` | R | Resolve records for owned or external domains |
| `dns.block_domain` | C | RPZ or sinkhole a domain |
| `dns.change_record` | C | Change a DNS record in an owned zone |
| `proxy.block_url` | C | Block a URL or category at the proxy/SWG |
| `waf.rule_mode` | C | Switch a WAF rule between log/count and block |
| `email.user_reports` / `email.url_clicks` | R | User-reported phishing and URL-rewrite click events |
| `email.dmarc_reports` | R | Parsed DMARC aggregate reports |
| `email.get_config` | R | Mail flow rules, connectors, allowlists |
| `email.change_config` | C | Change mail flow configuration |

**Cloud, Kubernetes and supply chain**
| Capability | Tier | Description |
|---|---|---|
| `cloud.revoke_sessions` | C | Invalidate sessions already issued to a role or principal |
| `cloud.detach_identity` | C | Detach an instance role or managed identity |
| `cloud.delete_key` | D | Delete an access key |
| `k8s.contain_workload` | C | Relabel, deny-all NetworkPolicy, cordon, scale |
| `k8s.revoke_service_account` | C | Revoke a service account's tokens and bindings |
| `scm.audit_logs` / `scm.secret_alerts` / `scm.read_code` | R | Source-control audit logs, secret-scanning alerts, code |
| `scm.revoke_token` | C | Revoke a source-control token or deploy key |
| `scm.rewrite_history` | D | Purge a secret from git history |
| `cicd.build_logs` | R | CI/CD pipeline logs |
| `cicd.disable_workflow` | C | Disable a pipeline or workflow |
| `sbom.search` | R | Find components across SBOMs |
| `registry.quarantine_artifact` | C | Quarantine a package or image |
| `registry.unpublish_package` | D | Unpublish a package |
| `secrets.rotate` | C | Rotate a secret (D when organization-wide) |
| `app.revoke_sessions` / `app.force_password_reset` | C | Application-level session and password control |
| `db.audit_logs` | R | Database audit logs |

**Exposure, intel, OT and AI**
| Capability | Tier | Description |
|---|---|---|
| `asm.assets` | R | Internet-facing asset inventory and exposures (EASM) |
| `ct.search` | R | Certificate transparency search |
| `cert.inventory` | R | Certificate inventory |
| `domain.registration` | R | Domain expiry, lock status, name servers |
| `domain.intel` | E | Lookalike/NRD feeds, WHOIS, URL scans |
| `tls.scan` | E | Active TLS check of **owned** endpoints (authorization-gated) |
| `brand.takedown_request` | C | Submit a takedown request |
| `ti.credential_exposures` | R | Leaked-credential and infostealer records |
| `ti.list_indicators` / `ti.update_indicator` | R / R* | Read and curate indicators in the TIP |
| `osint.search` | E | Fetch public advisories and news |
| `ot.get_alert` / `ot.asset_inventory` / `ot.config_change_log` | R | OT/ICS monitoring data |
| `remote_access.sessions` | R | Remote-access and vendor-access sessions |
| `ai.conversation_logs` | R | LLM prompt, response, retrieval and tool-call traces |
| `ai.agent_config` | R | An agent's tools, MCP config and scopes |
| `ai.disable_tool` / `ai.quarantine_rag_document` | C | Gate an agent tool; pull a poisoned RAG document |
| `emulation.run_test` | C | Run an authorized emulation test on an in-scope host |

**Operations, governance and reporting**
| Capability | Tier | Description |
|---|---|---|
| `siem.rule_health` / `siem.source_health` | R | Rule execution errors; log-source freshness and volume |
| `dashboard.publish` | C | Import or update a shared dashboard |
| `change.create` | R* | Open a change ticket |
| `audit.write_record` / `audit.search` | R* / R | Response-action audit log |
| `vuln.exceptions` | R | Vulnerability risk-acceptance register |
| `grc.controls` / `grc.risk_register` | R | Control matrix and risk register |
| `grc.upload_evidence` / `grc.update_risk` | R* | Write evidence and risk entries |
| `docs.get` | R | Fetch policy or runbook documents |
| `data.catalog` | R | Data classification and record counts |
| `backup.status` | R | Backup job and restore-test results |
| `training.records` | R | Awareness training and phishing-simulation results |

## Optional explicit mapping: `capabilities.yaml`

Put this in your project root or agent config to remove ambiguity:

```yaml
# capabilities.yaml: maps abstract capabilities to your tools
edr.process_tree: mcp__crowdstrike__get_process_tree
edr.isolate_host: mcp__crowdstrike__contain_host
siem.search:
  tool: mcp__splunk__search
  dialect: spl
idp.signin_logs:
  tool: mcp__entra__signins
email.get_message: manual   # agent asks the analyst to paste headers
preapproved_actions:        # tier C actions allowed without asking, keep this narrow
  - capability: edr.isolate_host
    when: "verdict=true_positive AND severity>=high AND asset.criticality!=crown_jewel"
```

`dialect` tells query-producing skills which language to write: `spl`, `kql`, `esql`, `eql`,
`lucene`, `yaral`, `cql` (LogScale), `s1ql`, `aql` (QRadar), `leql` (Rapid7), `sumo` (Sumo Logic), `xql` (Cortex), `lql` (FortiCNAPP), `mql` (Trellix Helix), `sql`, `osquery` or `sigma`.
