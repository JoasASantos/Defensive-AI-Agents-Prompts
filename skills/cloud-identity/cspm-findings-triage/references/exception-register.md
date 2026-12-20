# Accepted-risk (exception) register

The register is the only legitimate way to suppress a true finding. Keep it in version control (YAML/CSV) or
in the ticketing system, and feed it to the agent each run.

## Format

```yaml
- id: EX-014
  rule_id: "S3.8"                      # tool rule/control ID, exactly as the tool reports it
  tool: "any"                          # or a specific tool if the rule ID is tool-specific
  scope:                               # exact IDs or a narrow tag selector; never "*"
    resources: ["arn:aws:s3:::public-assets-prod"]
    tag_selector: null
  condition_accepted: "Bucket is publicly readable"
  justification: "Serves public marketing images; no sensitive data by design"
  compensating_controls:
    - "Bucket contains only objects written by the CI pipeline role"
    - "DSPM scan weekly; alert on any non-image MIME type"
  requested_by: "team-web"
  approver: "risk owner name/role"     # must differ from requester
  priority_class: "P2"                 # priority the finding would have without the exception
  created: "2026-10-01"
  expires: "2027-03-30"                # <= 180 days; <= 90 days for P1-class conditions
  review_ticket: "RISK-221"
```

## Rules the agent enforces
| Rule | Action when violated |
|---|---|
| Missing approver, expiry, or justification | Exception invalid → finding stays open; note in report |
| Approver equals requester | Invalid |
| `scope` is a wildcard or a whole account/subscription/project for a resource-level rule | Invalid; ask for narrow scope |
| Expiry > 180 days (or > 90 days for P1-class) | Cap at the limit and flag |
| P0 condition (active exploitation) | Cannot be accepted |
| Compensating control no longer true (e.g. DSPM found sensitive data in the "public assets" bucket) | Exception void → reopen as P1 |
| Expired | Reopen finding, tag `exception_expired`, notify owner and approver |
| Expiring in ≤ 14 days | List in weekly report "expiring soon" |

## Review cadence
- Weekly: expiring/expired list in the posture report.
- Quarterly: full review with risk owners; measure count, median age, and % renewed without change
  (high renewal-without-change rates signal exceptions used as permanent suppression).
