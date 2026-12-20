# Identity compromise signals cheat sheet

Event names below are what the vendors emit at the time of writing. They change: **verify against current
vendor documentation and your own logs.** Vendors are listed as examples; the skill works with any IdP that
exposes equivalent events.

## Microsoft Entra ID

### Sign-in result codes (SigninLogs `ResultType`)
| Code | Meaning | Investigation use |
|---|---|---|
| 0 | Success | Correlate with MFA details |
| 50126 | Invalid username or password | Spray/brute force |
| 50034 | User does not exist in tenant | Username enumeration / spray list quality |
| 50053 | Account locked (smart lockout) or sign-in from malicious IP blocked | Spray intensity |
| 50055 / 50057 | Password expired / account disabled | Attacker using stale credentials |
| 50074 / 50076 | Strong authentication required (MFA prompt) | **Password was correct** |
| 500121 | Strong authentication failed (denied, timeout) | MFA fatigue |
| 50158 | External security challenge not satisfied | Third-party MFA / conditional access |
| 53003 | Blocked by conditional access | Policy worked; password may still be valid |
| 530032 | Blocked by security defaults / policy | As above |

### Useful SigninLogs fields
`SessionId`, `CorrelationId`, `UniqueTokenIdentifier`, `IncomingTokenType` (e.g. `primaryRefreshToken`),
`AuthenticationRequirement`, `AuthenticationDetails` (method, `MFA requirement satisfied by claim in the token`),
`DeviceDetail.deviceId` / `isCompliant` / `isManaged`, `AutonomousSystemNumber`, `ClientAppUsed`, `RiskEventTypes_V2`,
`OriginalTransferMethod` (device code / token protection signals).

### Identity Protection risk detections (examples)
`unfamiliarFeatures`, `anonymizedIPAddress`, `impossibleTravel`, `maliciousIPAddress`, `leakedCredentials`,
`passwordSpray`, `anomalousToken`, `tokenIssuerAnomaly`, `suspiciousInboxForwarding`, `mcasSuspiciousInboxManipulationRules`,
`attackerinTheMiddle` (naming varies by version).

### AuditLogs `OperationName` values
| Operation | Signal |
|---|---|
| `User registered security info` / `User changed default security info` / `User deleted security info` | MFA method change |
| `Admin registered security info` | Helpdesk/admin added a method: verify ticket |
| `Register device` / `Add registered owner to device` / `Add device` | Device registration (PRT persistence) |
| `Consent to application` / `Add delegated permission grant` / `Add app role assignment to service principal` | OAuth consent |
| `Add service principal credentials` / `Update application – Certificates and secrets management` | App credential persistence |
| `Add member to role` / `Add eligible member to role` / `Add member to group` | Privilege change |
| `Reset password (by admin)` / `Change user password` / `Reset user password` | Credential change |
| `Update user` (StrongAuthenticationPhoneAppDetail / alternative phone changes) | MFA/recovery tampering |
| `Set federation settings on domain` / `Set domain authentication` | Federation backdoor: critical |

### Exchange / M365 unified audit (OfficeActivity)
`New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` (Outlook client), `Set-Mailbox` (`ForwardingSmtpAddress`,
`DeliverToMailboxAndForward`), `Add-MailboxPermission`, `Add-RecipientPermission`, `MailItemsAccessed`, `Send`,
`SearchQueryInitiatedExchange`, `FileDownloaded`, `AnonymousLinkCreated`.

## Okta (System Log `eventType`)
| eventType | Signal |
|---|---|
| `user.session.start` | Sign-in (check `outcome.result`, `outcome.reason` e.g. `INVALID_CREDENTIALS`, `VERIFICATION_ERROR`) |
| `user.authentication.auth_via_mfa` | MFA step outcome |
| `user.authentication.sso` | SSO into a downstream app (post-access scope) |
| `system.push.send_factor_verify_push` | Okta Verify push sent (fatigue counting) |
| `user.mfa.okta_verify.deny_push` | User denied push |
| `user.mfa.attempt_bypass` | MFA bypass attempt |
| `user.mfa.factor.activate` / `user.mfa.factor.deactivate` / `user.mfa.factor.reset_all` | MFA method change |
| `user.account.update_password` / `user.account.reset_password` | Password change |
| `user.account.lock` | Lockout (spray) |
| `user.session.impersonation.initiate` | Admin impersonation |
| `user.account.privilege.grant` / `group.user_membership.add` | Privilege change |
| `app.oauth2.as.consent.grant` | OAuth consent |
| `security.threat.detected` | ThreatInsight (spray/credential stuffing source) |
| `policy.evaluate_sign_on` | Policy decision with risk/behaviors |
Fields: `authenticationContext.externalSessionId`, `client.ipAddress`, `securityContext.asNumber`,
`securityContext.isProxy`, `client.userAgent.rawUserAgent`, `debugContext.debugData.behaviors`, `debugContext.debugData.risk`.

## Google Workspace (Reports API `login` application unless noted)
| Event | Signal |
|---|---|
| `login_success` / `login_failure` (`login_failure_type`) | Sign-in outcome |
| `login_challenge` / `login_verification` | 2SV / challenge result |
| `suspicious_login`, `suspicious_login_less_secure_app`, `suspicious_programmatic_login` | Google risk detection |
| `account_disabled_password_leak`, `account_disabled_hijacked` | Google-side compromise action |
| `2sv_enroll`, `2sv_disable` | MFA change |
| `recovery_email_edit`, `recovery_phone_edit`, `recovery_secret_qa_edit` | Recovery tampering |
| `password_edit` | Password change |
| `gov_attack_warning` | State-backed attack warning |
| `token` app: `authorize`, `revoke` | OAuth grants (`app_name`, `scope`) |
| `admin` app: `GRANT_ADMIN_PRIVILEGE`, `ASSIGN_ROLE` | Privilege change |

## Active Directory (Windows Security log)
4624, 4625, 4648 (explicit credentials), 4740, 4771, 4776, 4723/4724, 4728/4732/4756, 4768/4769 (Kerberos TGT/TGS;
unusual encryption type 0x17 on 4769 = possible Kerberoasting, route to an AD-focused skill).
Status codes: `0xC000006A` bad password, `0xC0000064` unknown user, `0xC0000234` locked, `0xC0000072` disabled,
`0xC000006F` outside logon hours, `0xC0000071` password expired.

## ASN type heuristics (impossible travel / AiTM)
| ASN type | Examples of what to expect | Weight |
|---|---|---|
| Corporate / SSE / VPN egress (org list) | Zscaler, Netskope, Prisma Access, corporate VPN ranges | Exclude from travel |
| Mobile carrier | CGNAT, geolocates to carrier hub | Weak geo; same-country hops are normal |
| Residential ISP | Home broadband; also residential proxies | Neutral; do not treat as clean |
| Hosting / cloud / VPS | DigitalOcean, OVH, Hetzner, AWS, Azure, GCP compute ranges | Strong signal for interactive user sign-in |
| Consumer VPN / anonymizer / Tor | NordVPN, Mullvad, Tor exits, iCloud Private Relay (benign) | Context-dependent |
