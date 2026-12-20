# Panther query pack (SQL, Snowflake dialect; PantherFlow where noted)

Check table and column names with `get_table_schema` / `list_log_type_schemas` first. Column names follow the
log type's schema (CloudTrail keeps AWS names, lower-cased in Snowflake). Databricks backends need small
syntax changes (JSON access with `:` → `.` or `get_json_object`).

1. **Everything an IP touched in 24 h (cross-source)**
   ```sql
   SELECT p_log_type, count(*) AS n, min(p_event_time) AS first_seen, max(p_event_time) AS last_seen
   FROM panther_views.public.all_logs          -- TODO-verify view name on your instance
   WHERE p_occurs_since('1 day') AND array_contains('203.0.113.7'::variant, p_any_ip_addresses)
   GROUP BY 1 ORDER BY n DESC;
   ```
2. **Everything a user did (cross-source)**
   ```sql
   SELECT p_event_time, p_log_type, p_any_ip_addresses
   FROM panther_views.public.all_logs
   WHERE p_occurs_since('1 day') AND array_contains('jdoe@example.com'::variant, p_any_usernames)
   ORDER BY p_event_time LIMIT 500;
   ```
3. **AWS root activity**
   ```sql
   SELECT p_event_time, eventname, sourceipaddress, useragent
   FROM panther_logs.public.aws_cloudtrail
   WHERE p_occurs_since('7 days') AND useridentity:type = 'Root' ORDER BY p_event_time DESC;
   ```
4. **Console logins without MFA**
   ```sql
   SELECT p_event_time, useridentity:arn AS arn, sourceipaddress
   FROM panther_logs.public.aws_cloudtrail
   WHERE p_occurs_since('1 day') AND eventname = 'ConsoleLogin' AND additionaleventdata:MFAUsed = 'No';
   ```
5. **CloudTrail tampering**
   ```sql
   SELECT p_event_time, eventname, useridentity:arn AS arn, sourceipaddress
   FROM panther_logs.public.aws_cloudtrail
   WHERE p_occurs_since('30 days')
     AND eventname IN ('StopLogging','DeleteTrail','UpdateTrail','PutEventSelectors','DeleteDetector');
   ```
6. **New IAM access keys and users**
   ```sql
   SELECT p_event_time, eventname, useridentity:arn AS actor, requestparameters:userName AS target
   FROM panther_logs.public.aws_cloudtrail
   WHERE p_occurs_since('7 days') AND eventname IN ('CreateAccessKey','CreateUser','CreateLoginProfile','AttachUserPolicy');
   ```
7. **Okta password spray (many users, one IP)**
   ```sql
   SELECT client:ipAddress AS ip, count(DISTINCT actor:alternateId) AS users, count(*) AS failures
   FROM panther_logs.public.okta_systemlog
   WHERE p_occurs_since('1 day') AND eventtype = 'user.session.start' AND outcome:result = 'FAILURE'
   GROUP BY 1 HAVING users >= 10 ORDER BY users DESC;
   ```
8. **Okta MFA factor reset / deactivation**
   ```sql
   SELECT p_event_time, eventtype, actor:alternateId AS actor, target
   FROM panther_logs.public.okta_systemlog
   WHERE p_occurs_since('7 days') AND eventtype IN ('user.mfa.factor.deactivate','user.mfa.factor.reset_all');
   ```
9. **GitHub: repository visibility changed to public**
   ```sql
   SELECT p_event_time, actor, repo, action
   FROM panther_logs.public.github_audit
   WHERE p_occurs_since('30 days') AND action = 'repo.access';
   ```
10. **Rule matches for one detection (what fired and on what)**
    ```sql
    SELECT p_event_time, p_alert_id, p_any_ip_addresses, p_any_usernames
    FROM panther_rule_matches.public.aws_cloudtrail
    WHERE p_occurs_since('7 days') AND p_rule_id = 'AWS.Console.RootLogin';
    ```
11. **Noisiest detections (metrics)**: MCP `get_rule_alert_metrics` over 30 d; or
    ```sql
    SELECT p_rule_id, count(DISTINCT p_alert_id) AS alerts
    FROM panther_rule_matches.public.aws_cloudtrail
    WHERE p_occurs_since('30 days') GROUP BY 1 ORDER BY alerts DESC LIMIT 20;
    ```
12. **PantherFlow: CloudTrail error bursts by principal** (console Search)
    ```
    panther_logs.public.aws_cloudtrail
    | where p_event_time > time.ago(1d) and errorCode != null
    | summarize errors = count() by userIdentity.arn
    | sort errors desc
    | limit 20
    ```
    (PantherFlow function names: TODO-verify against the PantherFlow reference.)

Notes: `p_occurs_since` prunes partitions; queries without it scan everything. Lower-case column names in
Snowflake are case-insensitive unless quoted.
