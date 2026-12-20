# Alias Mapping Guidance

Different organizations track activity clusters with their own names and their own boundaries. Two names
can describe the **same** actor, **overlapping** activity, or a **subset** (one vendor splits what another
merges). Treat alias tables as hypotheses with sources, not facts.

## Naming schemes (structure only; verify current conventions with each publisher)
| Publisher | Pattern | Notes |
|---|---|---|
| MITRE ATT&CK | `G####` group IDs, `C####` campaigns, `S####` software | Lists "Associated Groups" with citations; best neutral anchor |
| Microsoft | Weather-themed families: *Blizzard* (Russia), *Typhoon* (China), *Sandstorm* (Iran), *Sleet* (North Korea), *Tempest* (financially motivated), plus further families for other origins and motivations; `Storm-####` for developing clusters | Taxonomy introduced 2023, replaced element names (e.g. NOBELIUM, STRONTIUM) |
| CrowdStrike | Animal per origin: *Bear* (Russia), *Panda* (China), *Kitten* (Iran), *Chollima* (North Korea), *Spider* (eCrime), *Jackal* (hacktivist), others | |
| Mandiant / Google | `APT##`, `FIN##`, `UNC####` (uncategorized), `TEMP.*` (legacy) | UNC clusters are merged into named groups over time |
| Palo Alto Unit 42 | Constellation names (e.g. *... Ursa* for Russia, *... Taurus* for China); `CL-STA-####`/`CL-CRI-####` for clusters | |
| Secureworks | Element/color scheme: *IRON* (Russia), *BRONZE* (China), *COBALT* (Iran), *NICKEL* (North Korea), *GOLD* (eCrime) | |
| Proofpoint | `TA###` | |
| ESET, Kaspersky, Cisco Talos, others | Own names | |

## Illustrative example (verify before use)
The following is an **illustrative, widely published** mapping to show the format. Confirm each alias against
MITRE ATT&CK's group page and the vendors' current publications before putting it in a profile:

| Name | Naming org | Relationship | Source to check |
|---|---|---|---|
| APT29 | Mandiant / ATT&CK G0016 primary | anchor | ATT&CK G0016 |
| Midnight Blizzard (formerly NOBELIUM) | Microsoft | reported equivalent | Microsoft threat actor naming list |
| Cozy Bear | CrowdStrike | reported equivalent | ATT&CK G0016 associated groups |
| UNC2452 | Mandiant | merged into APT29 (2022) | Mandiant publication |
| The Dukes | ESET / F-Secure | reported equivalent | ATT&CK G0016 |

## Resolution rules
1. **Anchor** on ATT&CK `G####` when available; otherwise use the name from the most detailed primary source
   and say so.
2. **Equivalence** requires an explicit statement ("X, which overlaps with/also tracked as Y") from the naming
   vendor or an ATT&CK Associated Groups entry with citation. Record wording: "tracked as", "overlaps
   with", "shares tooling with" are different claims.
3. **Overlap ≠ identity.** Shared malware (commodity RATs, leaked tooling, open-source C2 frameworks) or shared
   infrastructure (bulletproof hosting) is weak evidence of identity.
4. **Ransomware**: distinguish the brand/operation (RaaS), affiliates (who intrude), and initial access
   brokers. Profiles of a ransomware brand must state which affiliate clusters are covered.
5. **Renames and merges**: record old names with the date they were retired; keep them as searchable aliases.
6. **Time-bound**: an alias mapping valid in 2021 may not hold after a group splits. Store `as_of`.
7. **Conflicts**: when vendors disagree, show both mappings with sources; do not pick one silently.
8. **LLM caution**: do not generate aliases from memory. If a mapping cannot be traced to a source in this
   session, mark it `unverified — needs source` and exclude it from the alias table used for searches.

## Using aliases operationally
- Build a search list (all aliases + malware names) for querying `ti.reports` and internal case history.
- Use the anchor name in Navigator layers and in hand-offs to `attack-coverage-mapper`.
