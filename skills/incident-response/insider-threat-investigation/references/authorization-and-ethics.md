# Insider investigation: authorization, scope, language and chain of custody

## 1. Authorization request (output this when step 0 fails)

```text
INSIDER-RISK INVESTIGATION - AUTHORIZATION REQUEST
Case code: <IR-INS-yyyy-nnn>  (do not use the person's name in titles)
Requested by: <analyst / SOC lead>   Date: <date>

Trigger: <DLP incident id / manager report / departure review policy ref> (summary, no conclusions)
Subject identifier(s): <employee ID / account>   Employment status: <active | notice given (date) | terminated (date)>
Proposed time window: <start> – <end>   (justification: <why this window>)
Proposed data sources: [ ] DLP incidents [ ] proxy/SWG [ ] DNS [ ] EDR telemetry [ ] SaaS audit logs
                       [ ] email metadata [ ] email content (requires explicit approval) [ ] device forensic image
Questions to answer: 1. <…> 2. <…>
Distribution of results: <case owner, legal>
Constraints known: <jurisdiction, works council/union agreement, BYOD, monitoring notice>

Approval (HR / legal / ethics per policy):
Name: ____________  Role: ____________  Date: ________  Reference: ________
Approved sources / depth: ____________  Expiry of authorization: ________
```

## 2. Scope checklist (all must be answered before querying)
- [ ] Authorization reference and approver recorded.
- [ ] Legal basis / policy cited by the approver (employee monitoring notice, acceptable-use policy, contract).
- [ ] Jurisdiction-specific requirements confirmed by legal (e.g., data-protection law, works-council consultation, notice obligations).
- [ ] Subject identifiers, time window, data sources and depth (metadata vs content) defined.
- [ ] Device ownership known (corporate vs BYOD).
- [ ] Distribution list defined; restricted case created.
- [ ] Authorization expiry date set.

## 3. Language rules

| Do not write | Write |
|---|---|
| "The employee stole customer lists" | "The account <pseudonym> exported 4,812 CRM records on <date> (ref)." |
| "Malicious insider" / "bad actor" | "Subject of review" |
| "He was planning to leave and take data" | "Activity volume on <dates> was 5.2× the account's 90-day p95. Notice was given on <date> (HR)." |
| "Suspicious behavior" (vague) | The specific action, volume, baseline and data classification |
| "Clearly intentional" | (omit; intent is not determinable from telemetry) |
| Personal-life details, health, finances | (omit; out of scope) |

Pronouns: refer to the subject by case pseudonym or role; use "they".

## 4. Bias checks (record answers in the report)
- Would this activity be notable if a different person in the same role did it? (peer baseline)
- Did the trigger (e.g., resignation, conflict with manager) influence what was searched? Was the same search run over the baseline period?
- Was each benign hypothesis given an actual test, not dismissed?
- Is any observation relying on a single data source with known gaps?
- Could the account have been used by someone else?

## 5. Chain-of-custody record

```text
Item ID: <E-nnn>   Case: <case code>
Description: <e.g., proxy log export for account X, 2026-02-01..2026-03-01>
Source system: <name>   Query / method: <exact query or tool action>
Collected by: <name>   Collected at: <UTC>
Hash (SHA-256): <…>   Storage location: <restricted evidence store path>
Transfers: <from → to, time, reason, signature>
```

## 6. Ending the investigation
- Report delivered to case owner and legal; agent outputs deleted from shared locations per retention policy.
- Authorization expiry respected: no queries after expiry without renewal.
- If closed as `no_notable_activity` or `notable_explained`, record that outcome clearly to protect the subject.
