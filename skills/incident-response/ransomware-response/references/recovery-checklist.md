# Ransomware: backup protection, tier-0 reset and recovery checklist

Each item: owner, status (`todo|doing|done|n/a`), evidence/ref. Tier C/D items go through
`containment-orchestrator` with explicit approval.

## A. Backup protection (hour 0–4)
- [ ] Inventory backup systems: on-prem servers, appliances, cloud backup vaults, storage snapshots, SaaS backup.
- [ ] Confirm at least one copy is **offline or immutable** and verify it by listing restore points (not by trusting the console dashboard).
- [ ] Review backup console admin logins (30 d): source IPs, accounts, MFA, times outside normal operations.
- [ ] Check for job deletions, retention reductions, immutability or object-lock changes, encryption-key changes, snapshot deletions (`cloud.audit_logs` for cloud vaults).
- [ ] Check backup servers for credential-access activity against the backup software database / config.
- [ ] Isolate backup infrastructure from production networks except verified restore paths (tier C).
- [ ] Rotate backup service-account and console credentials **from a clean workstation**, after scoping.
- [ ] Identify the last restore point **before earliest attacker activity**, not only before encryption.

## B. Identity tier 0 (plan in hours, execute in a coordinated window)
- [ ] List privileged accounts and groups (`idp.list_privileged`), service accounts with admin rights, sync/federation connectors.
- [ ] Find attacker-created accounts, group additions, GPOs, scheduled tasks via GPO, trusts, delegations, certificates/templates abuse.
- [ ] Decide: clean in place vs. restore DCs from a backup that predates the compromise (requires forest-recovery planning).
- [ ] Reset in this order, from a clean admin workstation: break-glass accounts → tier-0 admins → service accounts (coordinate with app owners) → krbtgt (first reset) → wait for replication and > maximum TGT lifetime (default 10 h) → krbtgt (second reset).
- [ ] Cloud IdP: revoke sessions for all admins, review conditional-access / sign-in policy changes, app registrations and service-principal credentials added during the window, federation settings.
- [ ] Remove unauthorized remote-access tools and RMM agents.

## C. Eradication gate (all must be true)
- [ ] Initial access vector identified and closed (patch, disable, MFA enforced) or compensating control approved.
- [ ] All known persistence enumerated (services, tasks, WMI subscriptions, run keys, GPOs, web shells, cloud identities).
- [ ] No attacker activity for ≥ 24 h after containment across EDR, identity and network telemetry.
- [ ] Detection content deployed for the actor's tools and TTPs (handoff to detection engineering).

## D. Recovery sequencing
1. **Isolated recovery environment (IRE)**: clean network segment, clean admin workstations, clean tools media.
2. **Identity**: restored / cleaned DCs and IdP connectors validated; tier-0 credentials reset.
3. **Core services**: DNS, DHCP, PKI, NTP, backup, management (patching, EDR console verified).
4. **Business applications** in business-owner priority order. For each:
   - [ ] Restore from a point predating attacker activity; scan with updated signatures and IOC hashes.
   - [ ] Patch to current; apply hardening that addresses the root cause.
   - [ ] Validate data integrity with the application owner.
   - [ ] Reconnect to production in stages with EDR installed and healthy before network access.
5. **Endpoints**: reimage (tier D) rather than clean; restore user data from pre-attack backups; scan.
6. **Heightened monitoring** ≥ 30 days: alerts on the actor's IOCs/TTPs, new admin accounts, backup console logins, mass file changes.

## E. Do not
- Do not reboot, power off or reimage encrypted hosts before evidence capture and IC approval.
- Do not delete encrypted files, notes or encryptor binaries (future decryptor; evidence).
- Do not restore over production from backups taken after the earliest attacker activity without scanning.
- Do not reconnect restored systems to networks where the attacker may still operate.
- Do not reuse credentials that existed during the compromise window.
- Do not let the agent or any analyst contact the actor or discuss payment; that path is executive + legal only.
