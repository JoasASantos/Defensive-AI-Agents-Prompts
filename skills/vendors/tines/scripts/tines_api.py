#!/usr/bin/env python3
"""Tines REST API read-mostly helper for blue-team agents (cases, stories, events, audit logs).

Status: NOT tested against a live tenant. Endpoints from the official docs (checked 2026-12):
  https://www.tines.com/api/  (cases/search, cases/get, cases/activities, cases/comments, stories/list,
  events/list, audit-logs/list, api-rate-limits)
Python 3 standard library only.

Environment:
  TINES_TENANT_URL   https://<tenant>.tines.com   (or your self-hosted URL; v3 case search is Cloud only)
  TINES_API_KEY      personal or service API key with the least team access needed (read)
  TINES_RESPONSE_API_KEY  optional separate key used only for --execute writes
Audit logs require a tenant-admin key.

Read subcommands:
  cases [--status open] [--priority high,critical] [--since 2026-12-01T00:00:00Z] [--text "..."] [--limit 100]
  case <case_id>            case (v2)
  activities <case_id>      case activity log (v2)
  stories [--search S] [--limit 100]
  events [--story-id N] [--limit 100]
  audit-logs [--limit 100]
Gated (dry-run unless --execute --confirm <case_id>):
  comment <case_id> "<markdown>"      tier R* (case state only), still gated so the agent shows the text first
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def call(method, path, body=None, params=None, response=False, retries=6):
    base = os.environ.get("TINES_TENANT_URL", "").rstrip("/")
    key = (os.environ.get("TINES_RESPONSE_API_KEY") if response else None) or os.environ.get("TINES_API_KEY")
    if not base or not key:
        die("Set TINES_TENANT_URL and TINES_API_KEY")
    url = base + path + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + key)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503) and attempt < retries - 1:
                # Tines sends Retry-After on both request-count and duration limits
                time.sleep(min(int(float(e.headers.get("Retry-After", 0) or 2 ** attempt)), 120))
                continue
            die("HTTP %s on %s %s: %s" % (e.code, method, path, e.read()[:500].decode(errors="replace")))
        except urllib.error.URLError as e:
            die("Connection error: %s" % e.reason)
    die("Retries exhausted")


def paged_v1(path, key, limit, params=None):
    """Page-number pagination with meta.next_page_number (v1/v2 list endpoints)."""
    params = dict(params or {})
    params["per_page"] = min(limit, 500)
    params["page"] = 1
    out = []
    while len(out) < limit:
        res = call("GET", path, params=params)
        out.extend(res.get(key) or [])
        nxt = (res.get("meta") or {}).get("next_page_number")
        if not nxt:
            break
        params["page"] = nxt
    return out[:limit]


def cmd_cases(a):
    nodes = []
    if a.status:
        nodes.append({"field": "status", "operator": "IS", "value": a.status})
    if a.priority:
        nodes.append({"field": "priority", "operator": "IS_ANY_OF", "value": a.priority.split(",")})
    if a.since:
        nodes.append({"field": "created_at", "operator": "AFTER", "value": a.since})  # value format TODO-verify
    if a.text:
        nodes.append({"field": "search", "operator": "CONTAINS_ALL", "value": a.text})
    body = {"sort": [{"field": "created_at", "direction": "DESC"}], "page": {"size": min(a.limit, 50)}, "include_total": True}
    if nodes:
        body["filter"] = nodes[0] if len(nodes) == 1 else {"op": "AND", "nodes": nodes}
    out, total = [], None
    while len(out) < a.limit:
        res = call("POST", "/api/v3/cases/search", body)
        out.extend(res.get("cases") or [])
        total = res.get("total", total)
        tok = res.get("next_page_token")
        if not tok:
            break
        body["page"]["token"] = tok
    return {"total": total, "cases": out[: a.limit]}


def main():
    p = argparse.ArgumentParser(description="Tines API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("cases")
    s.add_argument("--status", choices=["open", "closed"])
    s.add_argument("--priority", help="comma list: critical,high,medium,low,info")
    s.add_argument("--since", help="ISO 8601 UTC, e.g. 2026-12-01T00:00:00Z")
    s.add_argument("--text")
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("case").add_argument("case_id")
    s = sub.add_parser("activities")
    s.add_argument("case_id")
    s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("stories")
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("events")
    s.add_argument("--story-id")
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("audit-logs").add_argument("--limit", type=int, default=100)
    s = sub.add_parser("comment")
    s.add_argument("case_id")
    s.add_argument("text")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    a = p.parse_args()

    if a.cmd == "cases":
        out = cmd_cases(a)
    elif a.cmd == "case":
        out = call("GET", "/api/v2/cases/%s" % a.case_id)
    elif a.cmd == "activities":
        out = paged_v1("/api/v2/cases/%s/activities" % a.case_id, "activities", a.limit)
    elif a.cmd == "stories":
        out = paged_v1("/api/v1/stories", "stories", a.limit, {"search": a.search} if a.search else None)
    elif a.cmd == "events":
        # story_id filter parameter name: TODO-verify in events/list docs
        out = paged_v1("/api/v1/events", "events", a.limit, {"story_id": a.story_id} if a.story_id else None)
    elif a.cmd == "audit-logs":
        out = paged_v1("/api/v1/audit_logs", "audit_logs", a.limit)
    else:
        out = {"action": "tines.case_comment", "tier": "R*", "case_id": a.case_id, "text": a.text}
        if a.execute and a.confirm == a.case_id:
            out["result"] = call("POST", "/api/v2/cases/%s/comments" % a.case_id, {"value": a.text}, response=True)
        else:
            out.update(dry_run=True, note="Not posted. Re-run with --execute --confirm %s." % a.case_id)
    json.dump(out, sys.stdout, indent=2, default=str)
    print()


if __name__ == "__main__":
    main()
