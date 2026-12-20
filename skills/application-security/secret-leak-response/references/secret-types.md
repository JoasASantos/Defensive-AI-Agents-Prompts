# Secret types: identification, validity, rotation, misuse log sources

Formats change; confirm against the provider's current documentation. "Official check" = the only call the
agent may make with the secret, read-only, once, with explicit authorization. When in doubt, do not call.

| Type | Recognize by | Official read-only check (authorized only) | Contain | Misuse log source / key field |
|---|---|---|---|---|
| AWS access key | ID `AKIA` (long-term) / `ASIA` (STS temp), 20 chars; secret 40 chars | `aws sts get-caller-identity` | `UpdateAccessKey --status Inactive`, then delete after rotation; for roles: revoke older sessions (deny policy with `aws:TokenIssueTime`) | CloudTrail `userIdentity.accessKeyId` |
| Azure / Entra app secret | Client secret ~40 chars, often next to `client_id`/`tenant_id` GUIDs | Token request to tenant endpoint (avoid unless essential; prefer checking secret expiry in Entra) | Remove the credential from the app registration, add new; review app role assignments | Entra service principal sign-in logs (`ServicePrincipalId`, `ResourceDisplayName`) |
| Azure storage key / SAS | `AccountKey=` in connection string; SAS `sv=...&sig=` | Prefer metadata; avoid use | Rotate key1/key2; revoke SAS by rotating signing key or stored access policy | Storage logs `AuthenticationType`, `CallerIpAddress` |
| GCP service account key | JSON with `"type": "service_account"`, `private_key_id` | Prefer key metadata (`gcloud iam service-accounts keys list`) | Disable key, then delete; prefer Workload Identity Federation | Cloud Audit Logs `protoPayload.authenticationInfo.serviceAccountKeyName` |
| GitHub token | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` | `GET https://api.github.com/user` (or token-type equivalent) | Revoke token (user settings / org PAT policy / credential revocation API) | Org audit log `programmatic_access_type`, `hashed_token`, `actor_ip` |
| GitLab token | `glpat-`, `gldt-`, `glrt-` | `GET /api/v4/personal_access_tokens/self` | Revoke in UI/API | Audit events, `api_json.log` |
| Slack token | `xoxb-`, `xoxp-`, `xoxa-`, `xapp-`; webhooks `hooks.slack.com/services/` | `auth.test` | Revoke token / regenerate webhook | Slack audit logs (Enterprise) |
| Stripe | `sk_live_`, `rk_live_` | `GET /v1/account` (read-only) | Roll key in dashboard | Stripe request logs |
| Twilio / SendGrid | `SK` + 32 hex / `SG.` | Provider account endpoint | Delete key | Provider usage logs |
| Private key | `-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----` | None: compare public key fingerprint with authorized_keys/cert inventory | SSH: remove from authorized_keys/CA; TLS: revoke cert, reissue; code signing: revoke cert, assess signed artifacts | auth logs by key fingerprint; CT logs |
| JWT / session cookie | `eyJ...` three dot-separated parts | Decode locally only (no call): check `exp`, `iss`, `aud`, `sub` | Revoke sessions for `sub`, rotate signing key if the signing secret leaked | App/IdP logs by `jti`/session ID |
| DB connection string | `postgres://user:pass@`, `Server=...;Password=` | None: check with DBA | Change password, update app, kill sessions | DB audit logins by user + client host |
| Generic API key / webhook | Vendor-specific | Vendor's "whoami" if any | Regenerate | Vendor audit log |

Placeholders that are not secrets: `AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
`sk_test_` (test-mode, still rotate if it maps to a real account), `xxxx`, `<token>`, `${VAR}`, `${{ secrets.X }}`.

## History purge checklist
1. Rotation done and verified.
2. `git filter-repo --replace-text replacements.txt` (or BFG) on a fresh mirror clone.
3. Force-push all affected branches and tags (owner approval; coordinate: every clone must re-clone).
4. Ask the SCM provider support to remove cached views / PR refs if the repo was public.
5. Delete CI runs and artifacts that printed the secret; rebuild images; remove from registries.
6. Redact ticket/wiki history revisions (not just the latest version).
