# Example playbooks

Starting points, not drop-in production code. Thresholds live in `config`; adapt them to your environment.
All are written to the schema in `playbook-spec.md`. Start every new playbook in `status: shadow`.

---

## 1. Phishing submission triage (user-reported email)

ATT&CK: T1566.001 (attachment), T1566.002 (link). Manual baseline ≈ 18 min/submission.

```yaml
playbook:
  name: phishing-submission-triage
  version: "1.0.0"
  owner: soc-engineering
  status: shadow
  kill_switch: config.automation_enabled
trigger:
  type: mailbox
  source: email.get_message
  filter: "mailbox == 'phishing-report@corp'"
  dedupe: {key: "sha256(original.internet_message_id)", window_min: 1440, on_duplicate: link_to_existing_run}
config:
  ti_malicious_min_sources: 2
  purge_max_mailboxes_auto: 0          # purge is D: never automatic
  campaign_min_recipients: 3
  automation_enabled: true
steps:
  - id: parse
    type: action
    capability: email.get_message
    tier: R
    output: msg                         # headers, auth results (SPF/DKIM/DMARC), urls[], attachments[] (hashes only)
    on_failure: route_to_human
    next: dedupe_case
  - id: dedupe_case
    type: action
    capability: case.create
    tier: "R*"
    idempotency_key: "phish:{{msg.internet_message_id}}"
    output: case
    next: gate_simulation
  - id: gate_simulation
    type: decision
    branches:
      - {when: "msg.headers contains config.phish_sim_header OR msg.sender_ip in config.phish_sim_ips", next: end_btp_sim}
    default: find_recipients
  - id: find_recipients
    type: action
    capability: email.search
    tier: R
    with: {sender: "{{msg.from}}", subject: "{{msg.subject}}", urls: "{{msg.urls}}", lookback_h: 72}
    output: campaign
    next: enrich
  - id: enrich
    type: loop
    over: "{{msg.urls + msg.attachment_sha256 + [msg.sender_domain]}}"
    max_items: 50
    concurrency: 5
    do: [{capability: ti.lookup, tier: E}]
    on_failure: continue_with_gap
    next: gate_attachment
  - id: gate_attachment
    type: decision
    branches:
      - {when: "msg.attachments.count > 0 AND ti.unknown_hashes > 0", next: approve_sandbox}
    default: ai_triage
  - id: approve_sandbox                 # E tier, non-public file → ask first
    type: approval
    for_step: sandbox
    approver_group: soc-l1
    channel: chat_buttons
    present: [filename, sha256, sender, recipient_count]
    timeout_min: 30
    on_timeout: ai_triage
    on_reject: ai_triage
    next: sandbox
  - id: sandbox
    type: action
    capability: sandbox.submit
    tier: E
    timeout_s: 900
    on_failure: continue_with_gap
    next: ai_triage
  - id: ai_triage
    type: ai_step
    skill: phishing-triage
    trust: advisory
    validate: json_envelope_v1
    on_failure: route_to_human
    next: gate_verdict
  - id: gate_verdict
    type: decision
    branches:
      - {when: "ti.malicious_sources >= config.ti_malicious_min_sources OR sandbox.verdict == 'malicious'", next: check_clicks}
      - {when: "triage.verdict == 'false_positive' AND msg.auth.dmarc == 'pass' AND ti.malicious_sources == 0 AND campaign.recipients < config.campaign_min_recipients", next: end_fp}
    default: human_review
  - id: check_clicks
    type: action
    capability: proxy.logs
    tier: R
    with: {urls: "{{msg.urls}}", users: "{{campaign.recipients}}", lookback_h: 72}
    output: clicks
    next: approve_block
  - id: approve_block
    type: approval
    for_step: block_sender
    approver_group: soc-l1
    channel: chat_buttons
    present: [bluf, evidence_top5, campaign.recipients, clicks.users, rollback_steps]
    timeout_min: 15
    on_timeout: escalate
    next: block_sender
  - id: block_sender
    type: action
    capability: email.block_sender
    tier: C
    idempotency_key: "block_sender:{{msg.sender_address}}"
    on_failure: abort_and_alert
    next: request_purge
  - id: request_purge                   # D: named approver + justification
    type: approval
    for_step: purge
    approver_group: soc-l2
    require_justification: true
    present: [campaign.message_ids, campaign.recipients, executive_mailboxes]
    timeout_min: 60
    on_timeout: escalated_n2
    on_reject: gate_clicked
    next: purge
  - id: purge
    type: action
    capability: email.purge
    tier: D
    on_failure: abort_and_alert
    next: gate_clicked
  - id: gate_clicked
    type: decision
    branches:
      - {when: "clicks.users.count > 0 OR clicks.credential_post == true", next: end_escalate_identity}
    default: end_tp_contained
  - id: human_review
    type: human_task
    assignee_group: soc-l1
    sla_min: 240
    next: gate_verdict_human
  - {id: end_btp_sim, type: end, state: closed_btp, actions: [{capability: notify.send, with: {to: reporter, template: thanks_simulation}}]}
  - {id: end_fp, type: end, state: closed_fp, actions: [{capability: notify.send, with: {to: reporter, template: thanks_safe}}]}
  - {id: end_tp_contained, type: end, state: contained_pending_ir}
  - {id: end_escalate_identity, type: end, state: escalated_n2, next_skill: identity-compromise-investigation}
```

```mermaid
flowchart TD
  T[User reports email] --> P[Parse message R]
  P --> C[Create/dedupe case]
  C --> S{Phish simulation?}
  S -- yes --> BTP[Close BTP + thank reporter]
  S -- no --> R[Find other recipients R]
  R --> E[TI enrich public IOCs E]
  E --> A{Unknown attachment?}
  A -- yes --> AS[/Approve sandbox/] --> SB[Sandbox E]
  A -- no --> AI[phishing-triage skill advisory]
  SB --> AI
  AI --> V{Verdict gate}
  V -- malicious --> CL[Check clicks in proxy logs]
  V -- clear FP --> FP[Close FP + thank reporter]
  V -- unknown --> H[Human review]
  CL --> AB[/Approve block sender C/] --> BS[Block sender]
  BS --> AP[/Named approver: purge D/] --> PU[Purge mail]
  AP -- rejected --> K
  PU --> K{Anyone clicked or submitted creds?}
  K -- yes --> ID[Escalate: identity-compromise-investigation]
  K -- no --> TP[Contained, pending IR review]
```

---

## 2. EDR malware alert

ATT&CK: T1204.002, T1059. Manual baseline ≈ 25 min.

```yaml
playbook:
  name: edr-malware-alert
  version: "1.0.0"
  status: shadow
trigger:
  type: alert
  source: edr.get_alert
  filter: "alert.category in ['malware','ransomware','exploit'] AND alert.severity >= 'medium'"
  dedupe: {key: "sha256(host.id + file.sha256)", window_min: 60, on_duplicate: link_to_existing_run}
config:
  prevalence_rare_max: 5
  prevalence_common_min: 50
  max_hosts_auto_isolate: 1
steps:
  - {id: get_alert, type: action, capability: edr.get_alert, tier: R, output: alert, on_failure: route_to_human, next: ctx}
  - id: ctx
    type: parallel
    do:
      - {capability: edr.host_info, tier: R, output: host}
      - {capability: asset.lookup, tier: R, output: asset}
      - {capability: edr.process_tree, tier: R, output: tree}
      - {capability: edr.file_prevalence, tier: R, output: prev}
      - {capability: user.lookup, tier: R, output: user}
    on_failure: continue_with_gap
    next: ti
  - {id: ti, type: action, capability: ti.lookup, tier: E, with: {indicator: "{{alert.file.sha256}}"}, output: ti, on_failure: continue_with_gap, next: gate_action}
  - id: gate_action
    type: decision
    branches:
      - {when: "alert.control_action == 'blocked' AND tree.children.count == 0 AND prev.hosts <= config.prevalence_rare_max", next: spread_check}
      - {when: "alert.control_action in ['detected','allowed']", next: spread_check}
    default: human_review
  - id: spread_check
    type: action
    capability: edr.search_telemetry
    tier: R
    with: {sha256: "{{alert.file.sha256}}", lookback_h: 168}
    output: spread
    next: gate_contain
  - id: gate_contain
    type: decision
    branches:
      - {when: "alert.control_action == 'blocked' AND tree.children.count == 0", next: end_blocked}
      - {when: "(ti.malicious_sources >= 2 OR alert.family in config.ransomware_families) AND asset.criticality == 'workstation' AND spread.hosts <= config.max_hosts_auto_isolate", next: approve_isolate}
      - {when: "asset.criticality in ['crown_jewel','server'] OR spread.hosts > config.max_hosts_auto_isolate", next: escalate_ir}
      - {when: "prev.hosts >= config.prevalence_common_min AND alert.file.signed == true", next: human_review}
    default: human_review
  - id: approve_isolate
    type: approval
    for_step: isolate
    approver_group: soc-l2
    channel: chat_buttons
    timeout_min: 15
    on_timeout: escalate
    preapproved: {capability: edr.isolate_host, when: "verdict=='true_positive' AND severity>='high' AND asset.criticality=='workstation'"}
    next: isolate
  - id: isolate
    type: action
    capability: edr.isolate_host
    tier: C
    idempotency_key: "isolate:{{host.id}}"
    on_failure: abort_and_alert
    next: verify_isolation
  - {id: verify_isolation, type: action, capability: edr.host_info, tier: R, next: approve_ioc_block}
  - {id: approve_ioc_block, type: approval, for_step: block_hash, approver_group: soc-l2, timeout_min: 30, on_timeout: end_contained, next: block_hash}
  - {id: block_hash, type: action, capability: edr.add_ioc_block, tier: C, idempotency_key: "ioc:{{alert.file.sha256}}", next: end_contained}
  - {id: escalate_ir, type: end, state: escalated_n2, next_skill: incident-response-commander}
  - {id: human_review, type: human_task, assignee_group: soc-l1, next: gate_contain}
  - {id: end_blocked, type: end, state: closed_btp, note: "Blocked, no child processes; root-cause how file arrived"}
  - {id: end_contained, type: end, state: contained_pending_ir}
```

```mermaid
flowchart TD
  T[EDR alert] --> G[Get alert R]
  G --> X[Parallel context: host, asset, tree, prevalence, user]
  X --> TI[TI hash lookup E]
  TI --> S[Spread check across fleet R]
  S --> D{Containment gate}
  D -- blocked, no children --> B[Close: blocked, note root cause]
  D -- malicious + workstation + 1 host --> AP[/Approve or preapproved isolate C/]
  D -- server/crown jewel or >1 host --> IR[Escalate: incident-response-commander]
  D -- unclear --> H[Human review]
  AP --> I[Isolate host] --> VI[Verify isolation state]
  VI --> AB[/Approve hash block C/] --> HB[Block hash fleet-wide] --> E[Contained, pending IR]
```

---

## 3. Impossible travel / risky sign-in

ATT&CK: T1078.004 (cloud accounts), T1110.003 (password spraying context), T1621 (MFA request generation).

```yaml
playbook:
  name: impossible-travel-signin
  version: "1.0.0"
  status: shadow
trigger:
  type: alert
  source: siem.get_alert
  filter: "alert.rule in ['impossible_travel','atypical_travel','risky_signin']"
  dedupe: {key: "sha256(user.id + date(alert.time))", window_min: 240}
config:
  min_speed_kmh: 900
  corporate_egress: [list of NAT/VPN/SWG ranges]
steps:
  - {id: get_alert, type: action, capability: siem.get_alert, tier: R, output: alert, next: signins}
  - {id: signins, type: action, capability: idp.signin_logs, tier: R, with: {user: "{{alert.user}}", lookback_h: 72}, output: s, next: user}
  - {id: user, type: action, capability: idp.get_user, tier: R, output: u, next: audit}
  - {id: audit, type: action, capability: idp.audit_logs, tier: R, with: {target: "{{alert.user}}", lookback_h: 72}, output: aud, next: gate_benign}
  - id: gate_benign
    type: decision
    branches:
      - {when: "s.suspicious_ip in config.corporate_egress OR s.suspicious_asn in config.known_vpn_asns_used_by_user", next: end_fp}
      - {when: "s.suspicious.result == 'failure' AND s.suspicious.mfa == 'not_attempted'", next: end_btp_failed}
    default: gate_compromise
  - id: gate_compromise
    type: decision
    branches:
      - {when: "aud.new_mfa_method OR aud.new_inbox_rule OR aud.oauth_consent OR s.suspicious.result == 'success' AND s.suspicious.device_compliant == false", next: approve_revoke}
    default: human_review
  - id: approve_revoke
    type: approval
    for_step: revoke
    approver_group: soc-l2
    timeout_min: 15
    on_timeout: escalate
    present: [user.privilege, s.timeline, aud.changes, rollback_steps]
    next: revoke
  - {id: revoke, type: action, capability: idp.revoke_sessions, tier: C, idempotency_key: "revoke:{{u.id}}:{{date}}", on_failure: abort_and_alert, next: gate_privileged}
  - id: gate_privileged
    type: decision
    branches:
      - {when: "u.privileged == true OR u.is_service_account == true", next: escalate}   # never auto-disable privileged/service
    default: approve_reset
  - {id: approve_reset, type: approval, for_step: reset, approver_group: soc-l2, timeout_min: 30, on_timeout: escalate, next: reset}
  - {id: reset, type: action, capability: idp.reset_credentials, tier: C, next: notify_user}
  - {id: notify_user, type: action, capability: notify.send, tier: "R*", with: {to: "{{u.manager}}", template: account_secured}, next: end_contained}
  - {id: human_review, type: human_task, assignee_group: soc-l1, next: gate_compromise}
  - {id: escalate, type: end, state: escalated_n2, next_skill: identity-compromise-investigation}
  - {id: end_fp, type: end, state: closed_fp}
  - {id: end_btp_failed, type: end, state: closed_btp, note: "Failed attempt; check for spraying across users"}
  - {id: end_contained, type: end, state: contained_pending_ir}
```

```mermaid
flowchart TD
  T[Impossible travel alert] --> SI[Sign-ins 72h R] --> U[User profile R] --> AU[Directory audit 72h R]
  AU --> B{Corporate egress / known VPN?}
  B -- yes --> FP[Close FP, tuning hint]
  B -- failed, no MFA --> BTP[Close: failed attempt, spray check]
  B -- no --> C{Post-auth persistence or risky success?}
  C -- no/unclear --> H[Human review]
  C -- yes --> AR[/Approve revoke sessions C/] --> R[Revoke sessions]
  R --> P{Privileged or service account?}
  P -- yes --> E[Escalate: identity-compromise-investigation]
  P -- no --> AP[/Approve credential reset C/] --> RS[Reset creds] --> N[Notify manager] --> D[Contained]
```

---

## 4. IOC block request (analyst or TI feed)

ATT&CK: T1071 (C2 over application protocols), D3FEND outbound traffic filtering.

```yaml
playbook:
  name: ioc-block-request
  version: "1.0.0"
  status: shadow
trigger:
  type: case_event
  source: case.update
  filter: "case.task == 'block_ioc'"
  dedupe: {key: "sha256(ioc.type + ioc.value)", window_min: 1440}
config:
  block_ttl_days: 30                  # every block expires unless renewed
  never_block: [own_asns, rfc1918, cloud_provider_ranges, cdn_ranges, top_10k_domains, saas_allowlist]
steps:
  - {id: normalize, type: action, capability: case.update, tier: "R*", note: "refang, validate type, lowercase domain, strip URL params", next: gate_safety}
  - id: gate_safety
    type: decision
    branches:
      - {when: "ioc.value in config.never_block OR ioc.type == 'ipv4' AND ioc.is_private", next: end_reject}
    default: enrich
  - {id: enrich, type: action, capability: ti.lookup, tier: E, output: ti, on_failure: continue_with_gap, next: impact}
  - id: impact
    type: action
    capability: siem.search
    tier: R
    note: "Who talked to this IOC in the last 30d? (fw.traffic_logs, proxy.logs, dns.logs)"
    output: hits
    next: gate_impact
  - id: gate_impact
    type: decision
    branches:
      - {when: "hits.distinct_internal_hosts > 50", next: human_review}   # blocking may break business traffic
      - {when: "hits.distinct_internal_hosts > 0", next: spawn_hunt}
    default: approve_block
  - {id: spawn_hunt, type: action, capability: case.create, tier: "R*", note: "Investigate hosts already contacting IOC", next: approve_block}
  - id: approve_block
    type: approval
    for_step: block
    approver_group: soc-l2
    timeout_min: 30
    on_timeout: escalate
    present: [ioc, ti.summary, hits.summary, ttl, rollback_steps]
    next: block
  - id: block
    type: parallel
    do:
      - {capability: fw.block_indicator, tier: C, idempotency_key: "fw:{{ioc.value}}", with: {ttl_days: "{{config.block_ttl_days}}"}}
      - {capability: edr.add_ioc_block, tier: C, idempotency_key: "edr:{{ioc.value}}", when: "ioc.type in ['sha256','domain','ipv4']"}
    on_failure: abort_and_alert
    next: verify
  - {id: verify, type: action, capability: fw.get_rules, tier: R, note: "Confirm entry present with expiry", next: end_done}
  - {id: human_review, type: human_task, assignee_group: soc-l2, next: approve_block}
  - {id: end_reject, type: end, state: closed_btp, note: "Rejected: shared or internal infrastructure"}
  - {id: end_done, type: end, state: contained_pending_ir}
```

```mermaid
flowchart TD
  T[Block request] --> N[Normalize + validate IOC]
  N --> S{On never-block list / private?}
  S -- yes --> RJ[Reject with reason]
  S -- no --> E[TI enrich E] --> I[Impact: internal hosts that contacted IOC 30d]
  I --> G{Impact}
  G -- >50 hosts --> H[Human review: business impact]
  G -- 1-50 hosts --> HU[Open hunt case for those hosts] --> A
  G -- none --> A[/Approve block C/]
  H --> A
  A --> B[Block at FW + EDR with TTL] --> V[Verify entry + expiry] --> D[Done]
```
