#!/usr/bin/env python3
"""Tenable Cloud Security (Tenable Cloud Exposure, formerly Ermetic) read-only GraphQL CLI.
Python 3 standard library only.

Tested status: NOT tested against a live tenant.
Docs: https://developer.tenable.com/docs/cloud-security-integrations (objects Findings, Entities,
VulnerabilityInstances; cursor pagination first/after; poll at most once a day for bulk sync).
TODO-verify: the full GraphQL URL for your tenant and the auth header (Bearer token assumed, as for the
Tenable Cloud Exposure MCP server). Field names follow the developer-portal examples.
Required access: a Cloud Exposure service account with a read-only role scoped to the needed accounts.

Environment:
  TENABLE_CS_API_URL   full GraphQL endpoint URL (ends in /graphql), from your tenant's API docs
  TENABLE_CS_API_TOKEN service account secret / API token (sent as Authorization: Bearer)

Examples:
  tenable_cloud_security_api.py findings --severity Critical High --status Open --limit 200
  tenable_cloud_security_api.py entities --provider Aws --limit 500
  tenable_cloud_security_api.py vulns --vpr-severity Critical High --limit 200
  tenable_cloud_security_api.py raw --query-file q.graphql
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

TIMEOUT = 90

FINDINGS_QUERY = """
query Findings($first: Int, $after: String, $filter: FindingsFilter) {
  Findings(first: $first, after: $after, filter: $filter) {
    nodes { Id AccountId AccountName AccountPath Context CreationTime OpenTime StatusUpdateTime
            Description Link Policy Provider Remediation Resources Severity Status SubStatus }
    pageInfo { hasNextPage endCursor }
  }
}
"""

ENTITIES_QUERY = """
query Entities($first: Int, $after: String, $filter: EntitiesFilter) {
  Entities(first: $first, after: $after, filter: $filter) {
    nodes { Id Name Type: __typename AccountId AccountName Provider Region CreationTime SyncTime Tags Labels }
    pageInfo { hasNextPage endCursor }
  }
}
"""

VULNS_QUERY = """
query Vulns($first: Int, $after: String, $filter: VulnerabilityInstancesFilter) {
  VulnerabilityInstances(first: $first, after: $after, filter: $filter) {
    nodes { Id }
    pageInfo { hasNextPage endCursor }
  }
}
"""
# TODO-verify: filter input type names (FindingsFilter, EntitiesFilter, VulnerabilityInstancesFilter) and the
# VulnerabilityInstances node fields. Use `raw` with a query copied from your tenant's API explorer if these fail.


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def gql(query, variables):
    url, token = os.environ.get("TENABLE_CS_API_URL"), os.environ.get("TENABLE_CS_API_TOKEN")
    if not url or not token:
        die("set TENABLE_CS_API_URL and TENABLE_CS_API_TOKEN")
    if re.search(r"\bmutation\b", query):
        die("read-only CLI: GraphQL mutations are refused")
    body = json.dumps({"query": query, "variables": variables}).encode()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": "defensive-ai-agents-tenable-cs-cli/1.0"}
    for attempt in range(7):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("errors"):
                    die(f"GraphQL errors: {json.dumps(data['errors'])[:800]}")
                return data.get("data") or {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < 6:
                ra = e.headers.get("Retry-After")
                time.sleep(float(ra) if ra and ra.isdigit() else min(2 ** attempt, 60))
                continue
            die(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:500]}")
        except urllib.error.URLError as e:
            if attempt < 6:
                time.sleep(min(2 ** attempt, 60))
                continue
            die(f"network error: {e.reason}")
    die("retries exhausted")


def paginate(query, root, flt, limit, page=100):
    out, after, seen = [], None, set()
    while True:
        variables = {"first": min(page, max(limit - len(out), 1)), "after": after}
        if flt:
            variables["filter"] = flt
        conn = gql(query, variables).get(root) or {}
        out.extend(conn.get("nodes") or [])
        info = conn.get("pageInfo") or {}
        after = info.get("endCursor")
        if len(out) >= limit or not info.get("hasNextPage") or not after or after in seen:
            return out[:limit]
        seen.add(after)


def main():
    p = argparse.ArgumentParser(description="Tenable Cloud Security read-only GraphQL CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("findings")
    s.add_argument("--severity", nargs="*", help="e.g. Critical High (enum spelling TODO-verify)")
    s.add_argument("--status", nargs="*", help="e.g. Open")
    s.add_argument("--provider", nargs="*", help="e.g. Aws Azure Gcp")
    s.add_argument("--account-id", nargs="*")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("entities")
    s.add_argument("--provider", nargs="*")
    s.add_argument("--account-id", nargs="*")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("vulns")
    s.add_argument("--vpr-severity", nargs="*")
    s.add_argument("--resolved", choices=["true", "false"])
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("raw")
    s.add_argument("--query-file", required=True)
    s.add_argument("--variables", default="{}")
    args = p.parse_args()

    if args.cmd == "findings":
        f = {k: v for k, v in {"Severities": args.severity, "Statuses": args.status, "Providers": args.provider,
                                "AccountIds": args.account_id}.items() if v}
        result = paginate(FINDINGS_QUERY, "Findings", f, args.limit)
    elif args.cmd == "entities":
        f = {k: v for k, v in {"Providers": args.provider, "AccountIds": args.account_id}.items() if v}
        result = paginate(ENTITIES_QUERY, "Entities", f, args.limit)
    elif args.cmd == "vulns":
        f = {}
        if args.vpr_severity:
            f["VprSeverities"] = args.vpr_severity
        if args.resolved:
            f["Resolved"] = args.resolved == "true"
        result = paginate(VULNS_QUERY, "VulnerabilityInstances", f, args.limit)
    else:
        try:
            with open(args.query_file, encoding="utf-8") as fh:
                q = fh.read()
            variables = json.loads(args.variables)
        except (OSError, json.JSONDecodeError) as e:
            die(f"bad input: {e}")
        result = gql(q, variables)

    json.dump({"command": args.cmd, "count": len(result) if isinstance(result, list) else None,
               "results": result}, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
