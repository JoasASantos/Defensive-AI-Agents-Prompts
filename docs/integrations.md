# Vendor Integrations (MCP)

These skills are vendor-neutral: they request **capabilities** (`docs/capability-contract.md`). Integration
packs connect those capabilities to real products, preferably through **MCP servers**.

Each supported product has two parts:

```
integrations/<vendor>/
  README.md            # what is covered, MCP servers, auth, least-privilege scopes, capability map, gotchas
  capabilities.yaml    # capability -> MCP tool (or "api" / "manual") mapping, ready to merge
  mcp.json             # example MCP client config (Claude Code .mcp.json shape) using env-var placeholders
skills/vendors/<vendor>/
  SKILL.md             # vendor operating skill: query language, pivots, response actions, console paths
  references/          # query cookbook, API action reference, field map to OCSF/ECS
```

Vendor skills are **not installed by default**, so you only pay context for the products you run:

```bash
./install.sh --vendor crowdstrike-falcon --vendor wiz
./install.ps1 -Vendor crowdstrike-falcon,wiz
```

## Rules for integration packs

1. **Do not invent MCP servers or tool names.** Each MCP server listed records:
   - `type`: `official` (published by the vendor), `community` (third-party, named maintainer) or `none-known`.
   - Its source URL (repository or vendor docs), and the date it was checked.
   - Tool names copied from the server's own docs. If they cannot be confirmed, the mapping says
     `tool: TODO-verify` and the README explains how to list them (`/mcp` in Claude Code, `tools/list`).
2. **No MCP server?** Map capabilities to `api` (documented REST endpoint) or `manual`, and the vendor skill
   explains how to make the API call or where to click in the console.
3. **Least privilege.** List the read-only role or API scopes for tiers R and E, and keep the scopes for
   tier C/D actions separate. Recommend separate credentials for read and response.
4. **Secrets** appear only as environment-variable placeholders (`${FALCON_CLIENT_SECRET}`). Never put real values in a file.
5. **Community servers** carry a warning: review the code, pin a version or commit, and run with least privilege.
6. **Tier C/D actions** exposed by an MCP server are listed explicitly in the README, so they can be gated with
   `preapproved_actions` or blocked in the client's permission settings.

## Status labels used in the index

| Label | Meaning |
|---|---|
| `mcp-official` | Vendor-published MCP server |
| `mcp-community` | Community MCP server, to be reviewed before use |
| `api` | No known MCP server; REST/GraphQL API mapping provided |
| `manual` | Console-only steps; the skill generates queries and instructions |
