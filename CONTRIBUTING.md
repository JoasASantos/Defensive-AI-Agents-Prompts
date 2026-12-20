# Contributing

Thanks for helping defenders. Skills from practitioners who run these workflows every day are what make
this library useful.

## Adding a skill

1. Copy `templates/SKILL_TEMPLATE.md` to `skills/<category>/<your-skill>/SKILL.md`.
2. Write the frontmatter:
   - `name`: kebab-case, equal to the folder name, unique in the repo.
   - `description`: what the skill does **and when to use it**, with the phrases an analyst would type. Max 1024 chars.
     Agents pick skills based on this field, so it matters more than any other line.
3. Follow `docs/conventions.md` and use only capabilities from `docs/capability-contract.md`.
   For a new capability, open a PR that adds it to the contract with its action tier.
4. Put long material (query packs, cheat sheets, templates) in `references/` and link it from `SKILL.md`.
5. Run `python3 scripts/build_index.py` (validates and regenerates the indexes and the marketplace).

## Adding or fixing a vendor pack

Follow [`docs/integrations.md`](docs/integrations.md): cite the source of every MCP server, tool name and API
endpoint, mark anything unconfirmed `TODO-verify`, keep secrets as environment-variable placeholders, and keep API
scripts standard-library only and read-only by default.

## Quality bar

- **Vendor-neutral:** the workflow must not depend on one product. Vendor syntax goes in query packs, labeled.
- **Concrete:** thresholds, field names, decision tables and known false-positive patterns. Avoid generic advice.
- **Accurate:** cite ATT&CK IDs you have checked. Mark queries as "validate field names in your schema".
- **Safe:** keep the untrusted-input guardrail, approval gates for tier C/D actions and a degraded (manual) mode.
- **Testable:** include at least one worked example or sample input and output when you can. Sanitize real data.

## Reporting problems

Open an issue with the skill name, the agent and model used, a sanitized input, and what went wrong.
Do not include customer data, credentials or live malware.
