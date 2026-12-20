# Datadog Cloud SIEM query pack

Datadog log search syntax (Logs Explorer, `POST /api/v2/logs/events/search`, Cloud SIEM rule queries).
Attribute names below follow Datadog **standard attributes** (`@usr.*`, `@network.client.*`, `@evt.*`,
`@http.*`). Integration pipelines may remap differently: confirm with `get_datadog_security_signals_schema`
or the facet list before relying on a query. Time range is set outside the query (API `filter.from/to`).

## Signals
1. **Open high/critical signals (last 24 h)**
   ```
   status:(high OR critical) @workflow.triage.state:open
   ```
2. **All signals for one user (7 d pivot)**
   ```
   @usr.name:"jdoe@example.com"
   ```
3. **Signals by rule name pattern**
   ```
   @workflow.rule.name:*Brute*
   ```
4. **Top rules by signal count** (`analyze_datadog_security_signals`, SQL; table and column names: get them
   from `get_datadog_security_signals_schema`, TODO-verify)
   ```sql
   SELECT rule_name, COUNT(*) AS n FROM signals GROUP BY rule_name ORDER BY n DESC LIMIT 20
   ```

## Identity and authentication logs
5. **Failed logins then a success from the same IP** (run as two searches or use a rule with cases)
   ```
   @evt.category:authentication @evt.outcome:failure @network.client.ip:203.0.113.7
   @evt.category:authentication @evt.outcome:success @network.client.ip:203.0.113.7
   ```
6. **Okta MFA factor changes**
   ```
   source:okta @evt.name:(user.mfa.factor.deactivate OR user.mfa.factor.reset_all OR user.mfa.factor.activate)
   ```
7. **Logins from a new country for a user** (pull the user's countries over 30 d, compare with last 24 h)
   ```
   @evt.category:authentication @usr.name:jdoe* @evt.outcome:success
   ```
   Group by `@network.client.geoip.country.iso_code` in Logs Explorer or with the API and diff.

## Cloud
8. **AWS root account activity**
   ```
   source:cloudtrail @userIdentity.type:Root
   ```
9. **AWS console login without MFA**
   ```
   source:cloudtrail @evt.name:ConsoleLogin @additionalEventData.MFAUsed:No
   ```
10. **IAM persistence: new access keys or users**
    ```
    source:cloudtrail @evt.name:(CreateAccessKey OR CreateUser OR AttachUserPolicy OR CreateLoginProfile)
    ```
11. **Security tooling tampering (CloudTrail / GuardDuty)**
    ```
    source:cloudtrail @evt.name:(StopLogging OR DeleteTrail OR UpdateTrail OR DeleteDetector OR DisableSecurityHub)
    ```

## Web / App & API Protection
12. **Web attack traffic from one IP across services**
    ```
    @network.client.ip:203.0.113.7 @http.status_code:[400 TO 599]
    ```
13. **Suspicious user agents (scanners)**
    ```
    @http.useragent:(*sqlmap* OR *nuclei* OR *nikto* OR *masscan* OR *zgrab*)
    ```

## Notes
- Escape special characters (`: " ( ) [ ] { } * ?` and spaces) with `\` or quote the value.
- Wildcard at the start of a value is slow on large indexes; narrow by `source:` or `service:` first.
- Results are capped per page (1000 for API); follow `meta.page.after`.
