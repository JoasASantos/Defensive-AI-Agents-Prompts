#!/usr/bin/env python3
"""Sysdig Secure read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant. Endpoints come from Sysdig's official
@sysdig/secure-mcp-server (v0.0.9) and https://docs.sysdig.com/en/developer-tools/sysdig-api/ (checked 2026-12).

Environment:
  SYSDIG_SECURE_URL          e.g. https://us2.app.sysdig.com (UI/app host; same host the official MCP server calls)
  SYSDIG_SECURE_API_TOKEN    read-only team service account token (Bearer)
  SYSDIG_RESPONSE_API_TOKEN  separate token for Response Actions (only used by `respond`/`undo` with --execute)

Permissions: policy-events.read (events), sage.exec + risks.read (SysQL); others TODO-verify in the role editor.
Output: JSON on stdout, errors on stderr, non-zero exit code on failure.
Response actions are tier C/D: they only print the planned request unless --execute AND --confirm <target> are given.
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

UA = "defensive-ai-agents-sysdig/1.0"
RA_BASE = "/secure/response-actions/v1alpha1"
NOISE = 'not originator in ("benchmarks","compliance","cloudsec","scanning","hostscanning")'


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def parse_since(s):
    m = re.fullmatch(r"(\d+)([smhd])", s.strip())
    if not m:
        die("--since must look like 30m, 24h or 7d")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


class Client:
    def __init__(self, token_env="SYSDIG_SECURE_API_TOKEN"):
        self.base = os.environ.get("SYSDIG_SECURE_URL", "").rstrip("/")
        self.token = os.environ.get(token_env, "")
        if not self.base or not self.token:
            die(f"set SYSDIG_SECURE_URL and {token_env}")

    def request(self, method, path, params=None, body=None, retries=5):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", "Bearer " + self.token)
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", UA)
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries:
                    wait = e.headers.get("Retry-After")
                    time.sleep(float(wait) if wait and wait.isdigit() else min(2 ** attempt, 30))
                    continue
                detail = e.read().decode(errors="replace")[:500]
                die(f"HTTP {e.code} on {method} {path}: {detail}")
            except urllib.error.URLError as e:
                die(f"connection error on {path}: {e.reason}")
        die("retries exhausted")

    def cursor_pages(self, path, params, limit, items_key="data"):
        out, cursor = [], None
        while len(out) < limit:
            p = dict(params)
            if cursor:
                p = {"cursor": cursor, "limit": p.get("limit")}
            resp = self.request("GET", path, p)
            items = resp.get(items_key) or []
            out.extend(items)
            page = resp.get("page") or {}
            cursor = page.get("next") or resp.get("next") or resp.get("nextCursor")
            if not items or not cursor:
                break
        return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def cmd_events(a):
    c = Client()
    now = int(time.time() * 1e9)
    flt = a.filter or ""
    if not a.include_posture_noise:
        flt = f"{NOISE} and {flt}" if flt else NOISE
    params = {"from": now - parse_since(a.since) * 10**9, "to": now, "filter": flt, "limit": min(a.limit, 200)}
    emit(c.cursor_pages("/secure/events/v1/events", params, a.limit))


def cmd_event(a):
    emit(Client().request("GET", f"/secure/events/v1/events/{urllib.parse.quote(a.id)}"))


def cmd_event_fields(a):
    now = int(time.time() * 1e9)
    params = {"from": now - parse_since(a.since) * 10**9, "to": now, "filter": a.filter}
    emit(Client().request("GET", f"/secure/events/v2/eventFields/{urllib.parse.quote(a.field)}", params))


def cmd_process_tree(a):
    c = Client()
    eid = urllib.parse.quote(a.event_id)
    emit({"branches": c.request("GET", f"/api/process-tree/v1/process-branches/{eid}"),
          "tree": c.request("GET", f"/api/process-tree/v1/process-trees/{eid}")})


def cmd_threat_groups(a):
    c = Client()
    out, offset = [], 0
    while len(out) < a.limit:
        resp = c.request("GET", "/api/v1/threatsEngine/groups", {"limit": min(100, a.limit), "offset": offset})
        items = resp.get("data") or resp.get("groups") or (resp if isinstance(resp, list) else [])
        out.extend(items)
        if len(items) < min(100, a.limit):
            break
        offset += len(items)
    emit(out[:a.limit])


def cmd_threat_group(a):
    c = Client()
    gid = urllib.parse.quote(a.id)
    emit({"group": c.request("GET", f"/api/v1/threatsEngine/groups/{gid}"),
          "threats": c.request("GET", f"/api/v1/threatsEngine/groups/{gid}/threats", {"limit": 100}),
          "rules": c.request("GET", f"/api/v1/threatsEngine/groups/{gid}/rules", {"limit": 100}),
          "resources": c.request("GET", f"/api/v1/threatsEngine/groups/{gid}/resources", {"limit": 100})})


def cmd_runtime_results(a):
    params = {"limit": min(a.limit, 1000), "filter": a.filter, "sort": a.sort, "order": a.order}
    emit(Client().cursor_pages("/secure/vulnerability/v1/runtime-results", params, a.limit))


def cmd_scan_result(a):
    emit(Client().request("GET", f"/secure/vulnerability/v1/results/{urllib.parse.quote(a.id)}"))


def cmd_vulns(a):
    path = "/api/secure/analytics/v1/data/vulnerabilities/findings"
    # hasFix/hasExploit sent only when requested (semantics of "false" are not documented: TODO-verify)
    params = {"severity_in": a.severity, "hasException": "false", "limit": min(a.limit, 200),
              "hasFix": "true" if a.has_fix else None, "hasExploit": "true" if a.has_exploit else None}
    if a.image:
        path += "/by-image"
    emit(Client().request("GET", path, params))


def cmd_sysql(a):
    q = a.query if a.query.rstrip().endswith(";") else a.query + ";"
    emit(Client().request("GET", "/api/sysql/v2/query", {"q": q, "limit": a.limit, "offset": a.offset}))


def cmd_whoami(a):
    c = Client()
    emit({"user": c.request("GET", "/api/users/me"), "permissions": c.request("GET", "/api/users/me/permissions")})


def cmd_actions(a):
    emit(Client().request("GET", f"{RA_BASE}/actions", {"context_event_id": a.event_id}))


def cmd_executions(a):
    if a.id:
        emit(Client().request("GET", f"{RA_BASE}/action-executions/{urllib.parse.quote(a.id)}"))
    else:
        emit(Client().request("GET", f"{RA_BASE}/action-executions"))


def gated(a, plan):
    """Tier C/D gate: print the plan unless --execute and --confirm matches the target."""
    if not a.execute or not a.confirm or a.confirm != a.target:
        emit({"dry_run": True, "tier": "C/D", "plan": plan,
              "how_to_execute": "re-run with --execute --confirm <exact --target value> after human approval"})
        return False
    return True


def cmd_respond(a):
    try:
        params = json.loads(a.params)
    except json.JSONDecodeError as e:
        die(f"--params is not valid JSON: {e}")
    body = {"actionType": a.action, "parameters": params, "callerId": "defensive-ai-agents"}
    plan = {"method": "POST", "path": f"{RA_BASE}/action-executions", "body": body, "target": a.target}
    if gated(a, plan):
        emit(Client("SYSDIG_RESPONSE_API_TOKEN").request("POST", f"{RA_BASE}/action-executions", body=body))


def cmd_undo(a):
    plan = {"method": "DELETE", "path": f"{RA_BASE}/action-executions/{a.execution_id}", "target": a.target}
    if gated(a, plan):
        emit(Client("SYSDIG_RESPONSE_API_TOKEN").request(
            "DELETE", f"{RA_BASE}/action-executions/{urllib.parse.quote(a.execution_id)}"))


def main():
    p = argparse.ArgumentParser(description="Sysdig Secure read-only CLI (response actions gated)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("whoami", help="current principal and permissions")
    s.set_defaults(func=cmd_whoami)
    s = sub.add_parser("events", help="runtime security events")
    s.add_argument("--since", default="24h")
    s.add_argument("--filter", help='events filter DSL, e.g. severity in ("0","1","2","3")')
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--include-posture-noise", action="store_true", help="do not prepend the originator noise filter")
    s.set_defaults(func=cmd_events)
    s = sub.add_parser("event", help="one event by id")
    s.add_argument("id")
    s.set_defaults(func=cmd_event)
    s = sub.add_parser("event-fields", help="distinct values of an event field")
    s.add_argument("field")
    s.add_argument("--since", default="24h")
    s.add_argument("--filter")
    s.set_defaults(func=cmd_event_fields)
    s = sub.add_parser("process-tree", help="process branches and tree for an event")
    s.add_argument("event_id")
    s.set_defaults(func=cmd_process_tree)
    s = sub.add_parser("threat-groups", help="Threats Engine groups")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(func=cmd_threat_groups)
    s = sub.add_parser("threat-group", help="one Threats Engine group with threats, rules, resources")
    s.add_argument("id")
    s.set_defaults(func=cmd_threat_group)
    s = sub.add_parser("runtime-results", help="runtime vulnerability scan results")
    s.add_argument("--filter")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--sort", choices=["vulnTotalBySeverity", "runningVulnTotalBySeverity"])
    s.add_argument("--order", choices=["asc", "desc"])
    s.set_defaults(func=cmd_runtime_results)
    s = sub.add_parser("scan-result", help="full scan result by resultId")
    s.add_argument("id")
    s.set_defaults(func=cmd_scan_result)
    s = sub.add_parser("vulns", help="vulnerability findings")
    s.add_argument("--severity", default="critical,high")
    s.add_argument("--has-fix", action="store_true")
    s.add_argument("--has-exploit", action="store_true")
    s.add_argument("--image", action="store_true", help="group by image (/by-image)")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_vulns)
    s = sub.add_parser("sysql", help="run a SysQL query")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--offset", type=int, default=0)
    s.set_defaults(func=cmd_sysql)
    s = sub.add_parser("actions", help="list available Response Actions (read)")
    s.add_argument("--event-id")
    s.set_defaults(func=cmd_actions)
    s = sub.add_parser("executions", help="list Response Action executions or get one (read)")
    s.add_argument("--id")
    s.set_defaults(func=cmd_executions)
    s = sub.add_parser("respond", help="TIER C/D: submit a Response Action (dry run unless --execute --confirm)")
    s.add_argument("--action", required=True, help="actionType, e.g. ISOLATE_NETWORK, KILL_PROCESS")
    s.add_argument("--params", required=True, help="JSON object of action parameters")
    s.add_argument("--target", required=True, help="human-readable target, e.g. pod or host name")
    s.add_argument("--confirm", help="must equal --target to execute")
    s.add_argument("--execute", action="store_true")
    s.set_defaults(func=cmd_respond)
    s = sub.add_parser("undo", help="TIER C: undo a reversible Response Action (dry run unless --execute --confirm)")
    s.add_argument("execution_id")
    s.add_argument("--target", required=True)
    s.add_argument("--confirm")
    s.add_argument("--execute", action="store_true")
    s.set_defaults(func=cmd_undo)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
