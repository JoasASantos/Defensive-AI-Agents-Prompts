#!/usr/bin/env python3
"""OpenCTI GraphQL read-only CLI for blue-team agents.

Status: not tested against a live tenant. Standard library only.
Auth: env OPENCTI_URL, OPENCTI_TOKEN (Authorization: Bearer). Role: Access knowledge (+ Access cases for `cases`),
"Allow token usage". No write capabilities needed: this script refuses GraphQL mutations.
Docs: https://filigran.io/docs/develop/apis/graphql/
Field names follow OpenCTI 6.x/7.x conventions; validate against $OPENCTI_URL/schema (see references/api.md).
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def gql(query, variables=None, retries=5):
    base, token = os.environ.get("OPENCTI_URL"), os.environ.get("OPENCTI_TOKEN")
    if not base or not token:
        die("OPENCTI_URL and OPENCTI_TOKEN must be set")
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Accept": "application/json", "User-Agent": "defensive-ai-agents/1.0"}
    delay = 2
    for attempt in range(retries + 1):
        req = urllib.request.Request(base.rstrip("/") + "/graphql", data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                out = json.loads(resp.read().decode("utf-8", "replace"))
                if out.get("errors"):
                    die("GraphQL errors: " + json.dumps(out["errors"])[:800])
                return out.get("data", {})
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP 429, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            die(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"Network error: {e.reason}")
    die("Retries exhausted")


def paged(query, root, variables, limit):
    out, after = [], None
    while len(out) < limit:
        v = dict(variables, first=min(500, limit - len(out)), after=after)
        conn = gql(query, v).get(root) or {}
        out += [e["node"] for e in conn.get("edges", [])]
        pi = conn.get("pageInfo") or {}
        if not pi.get("hasNextPage") or not pi.get("endCursor"):
            break
        after = pi["endCursor"]
    return out[:limit]


def since(days):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def fgroup(filters):
    return {"mode": "and", "filters": filters, "filterGroups": []}


PI = "pageInfo { hasNextPage endCursor globalCount }"
META = "createdBy { name } objectMarking { definition } objectLabel { value }"


def cmd_about(a):
    return gql("{ about { version } me { name } }")


def cmd_observable(a):
    q = ("query($s: String, $first: Int, $after: ID) { stixCyberObservables(search: $s, first: $first, after: $after) { %s "
         "edges { node { id standard_id entity_type observable_value x_opencti_score created_at %s } } } }" % (PI, META))
    return {"value": a.value, "observables": paged(q, "stixCyberObservables", {"s": a.value}, a.limit)}


IND = ("id standard_id name pattern pattern_type x_opencti_score x_opencti_detection valid_from valid_until revoked "
       "confidence x_opencti_main_observable_type created_at " + META)


def cmd_indicator(a):
    q = ("query($s: String, $first: Int, $after: ID) { indicators(search: $s, first: $first, after: $after) { %s "
         "edges { node { %s } } } }" % (PI, IND))
    return {"value": a.value, "indicators": paged(q, "indicators", {"s": a.value}, a.limit)}


def cmd_reports(a):
    q = ("query($f: FilterGroup, $first: Int, $after: ID) { reports(filters: $f, first: $first, after: $after, "
         "orderBy: published, orderMode: desc) { %s edges { node { id name published report_types confidence "
         "createdBy { name } objectMarking { definition } } } } }" % PI)
    filters = [{"key": "published", "values": [since(a.days)], "operator": "gt"}]
    if a.contains:
        filters.append({"key": "objects", "values": [a.contains]})
    return {"reports": paged(q, "reports", {"f": fgroup(filters)}, a.limit)}


TYPES = {"intrusion-set": "Intrusion-Set", "malware": "Malware", "threat-actor": "Threat-Actor-Group",
         "campaign": "Campaign", "tool": "Tool", "vulnerability": "Vulnerability", "attack-pattern": "Attack-Pattern"}


def cmd_entity(a):
    q = ("query($types: [String], $s: String, $first: Int, $after: ID) { stixDomainObjects(types: $types, search: $s, "
         "first: $first, after: $after) { %s edges { node { id standard_id entity_type created_at "
         "... on IntrusionSet { name aliases description first_seen last_seen } "
         "... on Malware { name aliases is_family malware_types } "
         "... on Campaign { name aliases first_seen last_seen } "
         "... on Vulnerability { name description } "
         "... on AttackPattern { name x_mitre_id } } } } }" % PI)
    return {"entities": paged(q, "stixDomainObjects", {"types": [TYPES[a.type]], "s": a.name}, a.limit)}


def cmd_relations(a):
    # TODO-verify: fromOrToId argument name on your OpenCTI version
    q = ("query($id: [String], $first: Int, $after: ID) { stixCoreRelationships(fromOrToId: $id, first: $first, after: $after) "
         "{ %s edges { node { id relationship_type confidence start_time stop_time "
         "from { ... on BasicObject { id entity_type } } to { ... on BasicObject { id entity_type } } } } } }" % PI)
    return {"id": a.id, "relationships": paged(q, "stixCoreRelationships", {"id": [a.id]}, a.limit)}


def cmd_export(a):
    q = ("query($f: FilterGroup, $first: Int, $after: ID) { indicators(filters: $f, first: $first, after: $after, "
         "orderBy: created_at, orderMode: desc) { %s edges { node { %s } } } }" % (PI, IND))
    f = fgroup([{"key": "x_opencti_score", "values": [str(a.min_score)], "operator": "gte"},
                {"key": "created_at", "values": [since(a.days)], "operator": "gt"},
                {"key": "revoked", "values": ["false"]}])
    nodes = paged(q, "indicators", {"f": f}, a.limit)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    valid = [n for n in nodes if not n.get("valid_until") or n["valid_until"] > now]
    return {"filter": f, "count": len(valid), "indicators": valid}


def cmd_cases(a):
    q = ("query($s: String, $first: Int, $after: ID) { caseIncidents(search: $s, first: $first, after: $after, "
         "orderBy: created, orderMode: desc) { %s edges { node { id name severity priority created "
         "objectMarking { definition } } } } }" % PI)
    return {"cases": paged(q, "caseIncidents", {"s": a.search}, a.limit)}


def cmd_graphql(a):
    query = open(a.query_file).read() if a.query_file else a.query
    if not query:
        die("Give --query or --query-file")
    if re.search(r"^\s*mutation\b", query, re.I | re.M) or re.search(r"\bmutation\s*[\w({]", query, re.I):
        die("Mutations are not allowed in this read-only script")
    return gql(query, json.loads(a.variables) if a.variables else {})


def main():
    p = argparse.ArgumentParser(description="OpenCTI GraphQL read-only client (JSON to stdout)")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("about"); x.set_defaults(f=cmd_about)
    for n, fn in (("observable", cmd_observable), ("indicator", cmd_indicator)):
        x = s.add_parser(n); x.add_argument("value"); x.add_argument("--limit", type=int, default=20); x.set_defaults(f=fn)
    x = s.add_parser("reports"); x.add_argument("--days", type=int, default=7); x.add_argument("--contains", help="internal ID of an entity"); x.add_argument("--limit", type=int, default=25); x.set_defaults(f=cmd_reports)
    x = s.add_parser("entity"); x.add_argument("type", choices=sorted(TYPES)); x.add_argument("name"); x.add_argument("--limit", type=int, default=10); x.set_defaults(f=cmd_entity)
    x = s.add_parser("relations"); x.add_argument("id"); x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_relations)
    x = s.add_parser("export-indicators"); x.add_argument("--min-score", type=int, default=70); x.add_argument("--days", type=int, default=30); x.add_argument("--limit", type=int, default=5000); x.set_defaults(f=cmd_export)
    x = s.add_parser("cases"); x.add_argument("--search"); x.add_argument("--limit", type=int, default=20); x.set_defaults(f=cmd_cases)
    x = s.add_parser("graphql", help="Run a custom read-only query"); x.add_argument("--query"); x.add_argument("--query-file"); x.add_argument("--variables"); x.set_defaults(f=cmd_graphql)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
