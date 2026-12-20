# Detection-as-Code: Testing and Conversion

## Suggested repository layout

```
detections/
  rules/
    windows/process_creation/proc_creation_win_<name>.yml
    linux/...
    cloud/aws/...
  tests/
    <rule-id>/
      tp_01.json          # anonymized true-positive event(s)
      benign_01.json      # near-miss events that must not match
      expected.yml        # {tp_01.json: match, benign_01.json: no_match}
  pipelines/
    org_field_mapping.yml # custom pySigma pipeline for local field names
  runbooks/<rule-id>.md
  .github/workflows/sigma-ci.yml
```

## sigma-cli quick reference

```bash
pip install sigma-cli
sigma plugin list                       # available backends and pipelines
sigma plugin install splunk             # also: microsoft365defender / kusto, elasticsearch, qradar, crowdstrike ...

# Lint / validate
sigma check rules/

# Convert (always name the pipeline: it does the field mapping)
sigma convert -t splunk -p splunk_windows rules/windows/process_creation/x.yml
sigma convert -t splunk -p splunk_cim rules/...            # CIM data models
sigma convert -t kusto  -p microsoft_xdr rules/...         # Defender XDR advanced hunting
sigma convert -t kusto  -p sentinel_asim rules/...         # Sentinel ASIM (if the plugin version provides it)
sigma convert -t lucene -p ecs_windows rules/...           # Elastic Lucene / KQL-style
sigma convert -t eql    -p ecs_windows rules/...           # Elastic EQL
sigma convert -t esql   -p ecs_windows rules/...           # Elastic ES|QL
sigma convert -t qradar-aql ...                            # QRadar
# Multiple pipelines chain in order: -p sysmon -p org_field_mapping.yml
```

Backend, target and pipeline names change between plugin versions. Run `sigma plugin list` and
`sigma list targets` / `sigma list pipelines` to see what the installed version actually offers, and pin
plugin versions in CI.

Watch the output for:
- "field not mapped" warnings: the backend will emit the raw Sigma field name, which probably does not exist
  in your data. Add a custom pipeline mapping.
- Modifiers the backend cannot express (e.g., `fieldref`, some `re` flags) raise errors; rewrite or go native.

## Custom field mapping pipeline (example)

```yaml
name: org_field_mapping
priority: 100
transformations:
  - id: edr_process_fields
    type: field_name_mapping
    mapping:
      Image: process.executable
      CommandLine: process.command_line
      ParentImage: process.parent.executable
      OriginalFileName: process.pe.original_file_name
    rule_conditions:
      - type: logsource
        category: process_creation
```

## Testing a rule against fixtures

Options, in increasing fidelity:
1. **Offline matcher**: evaluate the rule against JSON fixtures with a local Sigma evaluation engine
   (several open-source projects exist, e.g., Python and Go Sigma evaluators, Chainsaw / Hayabusa for EVTX).
   Fast, good for CI, but uses Sigma field names, not your SIEM's.
2. **Lab index**: ingest fixtures into a test index/table and run the converted query. Tests the real field
   mapping. Recommended before production.
3. **Live emulation**: run the behavior (Atomic Red Team test for the technique, or a purple-team script) on a
   lab host with production sensors, then run the converted query. Highest fidelity; proves telemetry exists.

Fixture rules:
- One TP per selection branch (if `selection_img` has two OR branches, test both).
- Benign fixtures are the "legitimate cousin": same binary, legitimate args; or same args from a filtered parent.
- Anonymize: usernames → `user01`, hosts → `HOST-01`, internal IPs → RFC 5737 ranges (`192.0.2.0/24`).

## Minimal CI (GitHub Actions example)

```yaml
name: sigma-ci
on: [pull_request]
jobs:
  lint-convert:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install sigma-cli==<pinned> && sigma plugin install splunk elasticsearch
      - run: sigma check rules/
      - run: sigma convert -t splunk -p splunk_windows rules/windows/ > /dev/null
      - run: python scripts/check_unique_ids.py rules/
      - run: python scripts/run_fixture_tests.py rules/ tests/
```

## FP measurement protocol
1. Convert the rule for the production SIEM.
2. Run over 14 days minimum (30 preferred) with no row limit; capture: total hits, hits/day,
   distinct hosts, distinct users, top 10 values of the selection fields and parent process.
3. Cluster hits into patterns; for each pattern decide: benign (filter), suspicious (investigate now:
   you may have found an incident), or ambiguous (document in `falsepositives`).
4. Re-run after filters. Record before/after counts in the PR.
5. If 0 hits, prove the data exists: run a count of the logsource itself over the same window.
