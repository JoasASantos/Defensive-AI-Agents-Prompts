# Containment playbooks: actions, impact pre-checks, ordering, verification, rollback

Capability names refer to `docs/capability-contract.md`. Vendor examples are illustrative only.

## 1. Action matrix by target type

| Target | Narrow action (prefer first) | Broad action | Verification | Rollback |
|---|---|---|---|---|
| Process | `edr.kill_process` (+ block hash) | `edr.isolate_host` | Process absent in `edr.search_telemetry`; no respawn in 15 min (respawn ⇒ persistence) | n/a |
| File | `edr.quarantine_file` | `edr.add_ioc_block` hash fleet-wide | Quarantine event; no new executions of hash | Restore from quarantine |
| Host | Block specific ports / kill process | `edr.isolate_host`; if sensor down: switch port / NAC / VLAN / cloud SG | `edr.host_info` = contained; zero non-EDR flows in `fw.traffic_logs` | `edr.release_host` with approval |
| User (IdP) | `idp.revoke_sessions` + `idp.reset_credentials` | `idp.disable_user` | No successful sign-in after T(revoke) except verified user; no refresh-token use from attacker IP | `idp.enable_user`; user re-registers MFA |
| Privileged role | `idp.remove_role` | Disable account | `idp.list_privileged` no longer lists user; `idp.audit_logs` show removal | Re-grant via PAM with approval |
| Service principal / app | Remove credentials / secret, revoke consent | Disable SP | No token issuance for app ID in sign-in logs | Re-issue credential through change mgmt |
| Cloud access key | `cloud.disable_key` | Attach deny-all policy to user / role | API calls with key ID fail (`AccessDenied` / `InvalidClientTokenId`) | Re-enable key (rarely appropriate; rotate instead) |
| Cloud workload | `cloud.snapshot` then `cloud.quarantine_resource` | Stop instance (loses memory) | No flows from instance; role detached | Remove quarantine SG/policy |
| Mailbox | Remove rule / forwarding / delegate | Disable user | `email.mailbox_rules` clean; no new rules in audit 24 h | Re-create legitimate rules from pre-state |
| Sender / domain | `email.block_sender` (exact address) | Domain block | Blocked messages appear in mail trace | Remove block |
| IP / domain / URL | `fw.block_indicator` exact URL / FQDN | IP / ASN block | Block hits in logs; test from canary host | Remove entry; default expiry 30 d (IP), review at close (domain) |
| Web client / attack | `waf.change_rule` virtual patch for the exploited path | `waf.block` IP / ASN / geo | WAF events show blocks, app logs show no successful exploit payloads | Revert rule version |

## 2. Identity containment bundle (do all, in one window)

Cloud IdP account takeover leaves several independent re-entry paths. Containing only one is the most
common failure seen in BEC and cloud intrusions.

1. `idp.revoke_sessions` (refresh tokens, sessions, persistent cookies).
2. `idp.reset_credentials` (password; and MFA re-registration if any MFA method was added during the
   compromise window).
3. Remove attacker-registered MFA methods and devices (find them in `idp.audit_logs`: "register security info",
   "add device", "register device" in the compromise window). Equivalent action through the IdP admin console.
4. Revoke OAuth consents granted during the window (`idp.audit_logs`: consent to application, add delegated
   permission grant). Requires app-admin rights; log as tier C.
5. Remove app passwords / legacy protocol access if supported.
6. Mailbox: remove malicious inbox rules, forwarding, delegates (see `bec-investigation`).
7. Check for attacker-created identities, roles, federation trusts or app credentials (privileged cases).
8. If any sign-in succeeds from attacker infrastructure after steps 1–5 → `idp.disable_user` and re-check.

Note: access tokens already issued may remain valid until expiry (often ~60–90 min) unless the platform
supports continuous access evaluation. Keep monitoring through that window.

## 3. Impact pre-checks

| Question | Source | Stop / escalate if |
|---|---|---|
| What business service runs here? | `asset.lookup` | Crown jewel, revenue path, safety, regulated system |
| Is it tier 0 (DC, IdP, PAM, backup, hypervisor mgmt, CI/CD)? | `asset.lookup`, naming, `edr.host_info` | Yes → IC + owner sign-off |
| Who depends on this account? | Sign-in logs by account, service configs | Service account with > 1 dependent system |
| How many users / hosts does the indicator touch? | `edr.file_prevalence`, `proxy.logs`, `dns.logs` | > 5% fleet or business app |
| Is the indicator shared infrastructure? | `ti.lookup` / ASN / WHOIS | CDN, major cloud, SaaS, sinkhole |
| Change freeze / peak business event? | Change calendar | Yes → IC accepts risk explicitly |
| Will the attacker see it? | Does attacker control mailbox/chat/console of target? | Yes → coordinated mode, out-of-band comms |
| Can we still collect evidence after the action? | EDR isolation keeps the sensor channel; shutdown does not | Prefer isolation over power-off |

## 4. Ordering rules
1. Evidence first only if it costs minutes, not hours, and impact is not active.
2. Identity before network when the attacker uses valid accounts (blocking an IP is trivially bypassed).
3. Network before identity when malware beacons from hosts with no interactive attacker.
4. Persistence-aware: kill process **and** block hash **and** isolate, or the scheduled task re-launches it.
5. Privileged identities and tier 0 before standard users: they are the reinfection engine.
6. Notify users after their accounts are cut, through a channel the attacker does not control.
7. Communicate blocks to helpdesk/NOC before execution so they do not "fix" them.

## 5. Common failure patterns
- Password reset without session revoke → attacker keeps refresh token.
- Session revoke without removing attacker MFA method → attacker re-authenticates.
- Disabling a key and creating a new one for the same user without checking which other keys the attacker made.
- Isolating a host whose EDR sensor is tampered: console says "contained", host still talks. Verify with network logs.
- Blocking an IP that is a cloud egress for thousands of customers, or a CDN that serves your own site.
- Purging mail before collecting copies for the investigation.
- Leaving temporary blocks forever: set expiry and review at close.
