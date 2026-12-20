# Rollback matrix: live-state check, rollback and verification per action

Default expiries are those used by the response-action skills; the audit record's `expires_at` wins.
"Fresh approval" = a new approval, not the one that authorized the original action.

| Original action (skill) | Live-state check (R) | Rollback | Approval | Verify rollback | Default expiry |
|---|---|---|---|---|---|
| `edr.isolate_host` (host-isolation-action) | `edr.host_info` state = contained | `edr.release_host` | fresh, IC + eradication evidence | state normal; host reaches management services; no re-detection 1 h | none (review +24 h) |
| `edr.kill_process` (process-kill-action) | n/a (one-shot) | none; check the process did not restart | n/a | `edr.search_telemetry` no new instance | n/a |
| `edr.quarantine_file` (file-quarantine-action) | file in quarantine list | restore from EDR quarantine (operator step; no contract capability) | fresh, file owner + FP evidence | file present, hash allowed | permanent unless FP |
| `edr.add_ioc_block` hash/domain/IP (file-quarantine-action, ioc-block-action) | IOC entry present | remove the IOC entry (inverse use of `edr.add_ioc_block`) | covered by original expiry, else fresh | entry absent | hash: permanent with 1-year review; IP 30 d; domain 90 d |
| `fw.block_indicator` (ioc-block-action, firewall-rule-change-action) | entry in block list / EDL (`fw.get_rules`) | remove entry (`fw.change_rule`) | covered by original expiry, else fresh | entry absent; test connection allowed | IP 30 d; domain/URL 90 d |
| `fw.change_rule` (firewall-rule-change-action) | rule present with recorded ID and hash of config | restore pre-change rule from backup (`fw.change_rule`) | fresh unless expiry approved; change ticket | rule matches pre_state; hit counts normal | emergency rules 7–30 d → standard change |
| `waf.block` / `waf.change_rule` (waf-virtual-patch-action) | rule in policy, mode | set to log/count, then remove (`waf.change_rule`) | fresh; real patch evidence | mode/entry as intended; no FP complaints | until patch verified + 7 d |
| `email.block_sender` (sender-block-action) | entry in tenant/gateway block list | remove entry (inverse use of `email.block_sender`) | covered by original expiry, else fresh | entry absent; test message delivered | address 90 d; lookalike domain 180 d |
| `email.purge` (email-purge-action) | messages in recoverable items/quarantine | restore from soft-delete (operator step; no contract capability) | fresh, mail admin | messages back in mailbox | soft-delete retention window (often 14–30 d) |
| `idp.disable_user` (account-disable-action) | `idp.get_user` status disabled | `idp.enable_user` | fresh, IC + owner; credentials reset done | enabled; user signs in from known device; no risky sign-ins 24 h | none (review +72 h) |
| `idp.revoke_sessions` (session-revocation-action) | n/a (one-shot) | none | n/a | n/a | n/a |
| `idp.reset_credentials` (credential-reset-action) | n/a (one-shot) | none (user completes enrollment) | n/a | user enrolled verified MFA methods only | n/a |
| `idp.remove_role` (privilege-removal-action) | `idp.list_privileged` membership absent | re-grant from pre_state (operator step / PIM; no contract capability) | fresh, role owner + IAM lead | membership restored, eligible vs active as before | none (review +7 d) |
| `cloud.disable_key` (cloud-key-revocation-action) | key status inactive | normally **no** re-enable: issue a new key; re-enable only with owner + IC (operator step) | fresh | workload healthy with new key | permanent (rotate) |
| `cloud.quarantine_resource` (cloud-resource-quarantine-action) | quarantine SG/policy/tag attached (`cloud.inventory`, `cloud.iam_policies`) | restore SGs/role from pre_state, or rebuild clean (preferred) | fresh, owner + IC | SGs/role equal pre_state; health checks pass | until investigation closed |
| Kubernetes quarantine (k8s-workload-containment-action) | label, NetworkPolicy, cordon (`k8s.inventory`) | uncordon, restore replicas/HPA, resume GitOps, delete policy after pod deletion (operator steps) | fresh, app + platform owner | node schedulable; workload healthy | until evidence collected |

## Drift causes to check before re-applying
- EDR: sensor reinstall, re-image, device ID change (new agent ID → isolation not carried over).
- IdP: hybrid sync re-enabled an account disabled only in the cloud (or the reverse); PIM re-activation.
- Firewall/WAF: policy push from a central manager overwrote a local change; IaC (Terraform) re-applied.
- Cloud: IaC drift correction reverted security groups; autoscaling replaced the instance.
- Kubernetes: GitOps sync reverted labels/replicas; HPA scaled back up.
