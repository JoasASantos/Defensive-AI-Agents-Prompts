#!/usr/bin/env python3
"""Wiz GraphQL read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant. Query shapes for issuesV2 and vulnerabilityFindings come
from the open-source cartography Wiz module; graphSearch is TODO-verify (see references/api.md).
Docs: https://docs.wiz.io/ (Wiz API, login required); https://github.com/cartography-cncf/cartography
Required scopes (read-only service account): read:issues, read:vulnerabilities, read:resources
(names TODO-verify). This script never sends mutations.

Environment:
  WIZ_CLIENT_ID, WIZ_CLIENT_SECRET   service account credentials
  WIZ_API_URL                        e.g. https://api.us17.app.wiz.io/graphql
  WIZ_AUTH_URL                       optional, default https://auth.app.wiz.io/oauth/token

Examples:
  wiz_api.py issues --since 24h --severity CRITICAL HIGH --limit 200
  wiz_api.py threats --since 7d
  wiz_api.py vulns --kev-only --limit 500
  wiz_api.py graph --query-file explorer_export.json
  wiz_api.py raw --query-file q.graphql --variables '{"first": 50}'
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

DEFAULT_AUTH_URL = "https://auth.app.wiz.io/oauth/token"
TIMEOUT = 60

ISSUES_QUERY = """
query Issues($first: Int, $after: String, $filterBy: IssueFilters) {
  issuesV2(filterBy: $filterBy, first: $first, after: $after) {
    nodes {
      id createdAt updatedAt statusChangedAt status severity type
      control { id name description resolutionRecommendation }
      sourceRule { id name }
      project { id name }
      entitySnapshot { id type nativeType name cloudPlatform region subscriptionExternalId subscriptionName providerId externalId }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

VULNS_QUERY = """
query Vulns($first: Int, $after: String, $filterBy: VulnerabilityFindingFilters) {
  vulnerabilityFindings(filterBy: $filterBy, first: $first, after: $after) {
    nodes {
      id name CVSSSeverity score hasExploit hasCisaKevExploit status
      firstDetectedAt lastDetectedAt fixedVersion detailedName version locationPath portalUrl
      vulnerableAsset { ... on VulnerableAssetBase { id type name region providerUniqueId cloudPlatform subscriptionExternalId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

# TODO-verify: graphSearch signature against your tenant schema.
GRAPH_QUERY = """
query Graph($query: GraphEntityQueryInput, $first: Int, $after: String) {
  graphSearch(query: $query, first: $first, after: $after) {
    nodes { entities { id name type properties } }
    pageInfo { hasNextPage endCursor }
  }
}
"""


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def parse_since(value):
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_post(url, data, headers, retries=6):
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                wait = e.headers.get("Retry-After")
                time.sleep(float(wait) if wait and wait.isdigit() else min(2 ** attempt, 30))
                continue
            body = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} from {urllib.parse.urlparse(url).netloc}: {body}")
        except urllib.error.URLError as e:
            if attempt < retries:
                time.sleep(min(2 ** attempt, 30))
                continue
            die(f"network error: {e.reason}")
    die("retries exhausted")


def get_token():
    cid, secret = os.environ.get("WIZ_CLIENT_ID"), os.environ.get("WIZ_CLIENT_SECRET")
    if not cid or not secret:
        die("set WIZ_CLIENT_ID and WIZ_CLIENT_SECRET")
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials", "audience": "wiz-api",
        "client_id": cid, "client_secret": secret,
    }).encode()
    resp = http_post(os.environ.get("WIZ_AUTH_URL", DEFAULT_AUTH_URL), data,
                     {"Content-Type": "application/x-www-form-urlencoded"})
    token = resp.get("access_token")
    if not token:
        die("token response had no access_token")
    return token


def gql(token, query, variables):
    url = os.environ.get("WIZ_API_URL")
    if not url:
        die("set WIZ_API_URL, e.g. https://api.us17.app.wiz.io/graphql")
    if re.search(r"^\s*mutation\b|\bmutation\s*[({\w]", query):
        die("read-only CLI: GraphQL mutations are refused")
    body = json.dumps({"query": query, "variables": variables}).encode()
    resp = http_post(url, body, {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                                 "Accept": "application/json", "User-Agent": "defensive-ai-agents-wiz-cli/1.0"})
    if resp.get("errors"):
        die(f"GraphQL errors: {json.dumps(resp['errors'])[:800]}")
    return resp.get("data") or {}


def paginate(token, query, connection, variables, limit, page_size=100):
    out, after, seen = [], None, set()
    while True:
        v = dict(variables)
        v["first"] = min(page_size, max(limit - len(out), 1))
        v["after"] = after
        conn = gql(token, query, v).get(connection) or {}
        out.extend(conn.get("nodes") or [])
        info = conn.get("pageInfo") or {}
        after = info.get("endCursor")
        if len(out) >= limit or not info.get("hasNextPage") or not after or after in seen:
            return out[:limit]
        seen.add(after)


def cmd_issues(args, token, types=None):
    f = {}
    if args.status:
        f["status"] = args.status
    if args.severity:
        f["severity"] = args.severity
    if types or args.type:
        f["type"] = types or args.type
    if args.since:
        f["statusChangedAt"] = {"after": parse_since(args.since)}
    return paginate(token, ISSUES_QUERY, "issuesV2", {"filterBy": f}, args.limit)


def cmd_vulns(args, token):
    nodes = paginate(token, VULNS_QUERY, "vulnerabilityFindings", {"filterBy": {}}, args.limit)
    if args.kev_only:
        nodes = [n for n in nodes if n.get("hasCisaKevExploit")]
    if args.exploit_only:
        nodes = [n for n in nodes if n.get("hasExploit")]
    if args.cve:
        nodes = [n for n in nodes if (n.get("name") or "").upper() == args.cve.upper()]
    return nodes


def read_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        die(f"cannot read {path}: {e}")


def main():
    p = argparse.ArgumentParser(description="Wiz read-only GraphQL CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("issues", "threats"):
        s = sub.add_parser(name, help="Issues (threats = type THREAT_DETECTION)")
        s.add_argument("--since", help="statusChangedAt window, e.g. 24h, 7d")
        s.add_argument("--status", nargs="*", default=["OPEN", "IN_PROGRESS"])
        s.add_argument("--severity", nargs="*")
        s.add_argument("--type", nargs="*", help="CLOUD_CONFIGURATION TOXIC_COMBINATION THREAT_DETECTION")
        s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("vulns", help="vulnerabilityFindings")
    s.add_argument("--kev-only", action="store_true")
    s.add_argument("--exploit-only", action="store_true")
    s.add_argument("--cve")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("graph", help="Security Graph query from an Explorer JSON export (TODO-verify)")
    s.add_argument("--query-file", required=True)
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("raw", help="any read-only GraphQL query")
    s.add_argument("--query-file", required=True)
    s.add_argument("--variables", default="{}")

    args = p.parse_args()
    token = get_token()

    if args.cmd == "issues":
        result = cmd_issues(args, token)
    elif args.cmd == "threats":
        result = cmd_issues(args, token, types=["THREAT_DETECTION"])
    elif args.cmd == "vulns":
        result = cmd_vulns(args, token)
    elif args.cmd == "graph":
        try:
            q = json.loads(read_file(args.query_file))
        except json.JSONDecodeError as e:
            die(f"query file is not JSON: {e}")
        result = paginate(token, GRAPH_QUERY, "graphSearch", {"query": q}, args.limit)
    else:
        try:
            variables = json.loads(args.variables)
        except json.JSONDecodeError as e:
            die(f"--variables is not JSON: {e}")
        result = gql(token, read_file(args.query_file), variables)

    json.dump({"command": args.cmd, "count": len(result) if isinstance(result, list) else None,
               "results": result}, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
