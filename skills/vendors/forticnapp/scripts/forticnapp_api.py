#!/usr/bin/env python3
"""forticnapp_api.py - small read-first CLI for the Fortinet FortiCNAPP (Lacework API 2.0).

Status: NOT tested against a live tenant. Endpoints confirmed in the Lacework API 2.0 OpenAPI spec
(served at https://<account>.lacework.net/api/v2/docs) and the FortiCNAPP API reference
(https://docs.fortinet.com/document/forticnapp/latest/api-reference), checked 2026-12.

Environment:
  FORTICNAPP_API_BASE_URL   https://<account>.lacework.net
  FORTICNAPP_KEY_ID         API key ID (service user with a read-only role by default)
  FORTICNAPP_API_SECRET     API key secret (sent only to /api/v2/access/tokens in X-LW-UAKS)
  FORTICNAPP_ACCOUNT_NAME   optional sub-account (Account-Name header)

Permissions: read-only role for every subcommand except `comment` and `close`, which need a user allowed to
update alerts -- use a separate response key. `close` is irreversible (closed alerts cannot be reopened).

Rate limit: 480 requests/hour per user per API functionality; HTTP 429 is retried using RateLimit-Reset.
Search windows: max 7 days per request (the script refuses longer --since values).

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Alert-state actions print a dry run unless --execute and --confirm <alertId> are both given.
Standard library only.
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

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5
CLOSE_REASONS = {0: "Other", 1: "False positive", 2: "Not enough information",
                 3: "Malicious and have resolution in place", 4: "Expected because of routine testing",
                 5: "Expected behavior"}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class Client:
    def __init__(self):
        self.base = (os.environ.get("FORTICNAPP_API_BASE_URL") or "").rstrip("/")
        self.key_id = os.environ.get("FORTICNAPP_KEY_ID")
        self.secret = os.environ.get("FORTICNAPP_API_SECRET")
        self.account = os.environ.get("FORTICNAPP_ACCOUNT_NAME")
        if not self.base or not self.key_id or not self.secret:
            die("FORTICNAPP_API_BASE_URL, FORTICNAPP_KEY_ID and FORTICNAPP_API_SECRET must be set")
        if not self.base.startswith("https://"):
            self.base = "https://" + self.base
        self.token = None
        self.token_exp = 0

    def _auth(self):
        if self.token and time.time() < self.token_exp - 60:
            return
        body = json.dumps({"keyId": self.key_id, "expiryTime": 3600}).encode()
        req = urllib.request.Request(self.base + "/api/v2/access/tokens", data=body, method="POST",
                                     headers={"X-LW-UAKS": self.secret, "Content-Type": "application/json",
                                              "Accept": "application/json", "User-Agent": UA})
        r = self._send(req)
        self.token = r.get("token")
        if not self.token:
            die("token request returned no token")
        self.token_exp = time.time() + 3600

    def _send(self, req):
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    wait = 2 ** attempt * 5
                    reset = e.headers.get("RateLimit-Reset")
                    if reset and reset.isdigit():
                        wait = max(1, min(300, int(reset)))
                    print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("gave up after %d retries" % MAX_RETRIES)

    def _headers(self, json_body):
        h = {"Authorization": "Bearer " + self.token, "Accept": "application/json",
             "Content-Type": "application/json", "User-Agent": UA}
        if self.account:
            h["Account-Name"] = self.account
        return h

    def call(self, method, path_or_url, params=None, body=None):
        self._auth()
        url = path_or_url if path_or_url.startswith("http") else self.base + path_or_url
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        return self._send(urllib.request.Request(url, data=data, method=method, headers=self._headers(data)))

    def paged(self, method, path, params=None, body=None, limit=1000):
        """Follow paging.urls.nextPage (GET, full URL) until limit rows."""
        out = []
        r = self.call(method, path, params, body)
        while True:
            rows = r.get("data") or []
            if isinstance(rows, dict):
                rows = [rows]
            out.extend(rows)
            nxt = ((r.get("paging") or {}).get("urls") or {}).get("nextPage")
            if len(out) >= limit or not nxt:
                break
            r = self.call("GET", nxt)
        return out[:limit]


def window(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    if delta > timedelta(days=7):
        die("the API accepts at most 7 days per request; loop over windows for longer ranges")
    end = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return (end - delta).strftime(fmt), end.strftime(fmt)


def search_body(a, filters=None, extra=None):
    start, end = window(a.since)
    body = {"timeFilter": {"startTime": start, "endTime": end}}
    flt = list(filters or [])
    for f in getattr(a, "filter", None) or []:
        try:
            field, expr, value = f.split(":", 2)
        except ValueError:
            die("--filter must be field:expression:value, e.g. severity:eq:Critical")
        flt.append({"field": field, "expression": expr, "value": value})
    if flt:
        body["filters"] = flt
    if extra:
        body.update(extra)
    return body


def cmd_alerts(c, a):
    flt = []
    if a.severity:
        flt.append({"field": "severity", "expression": "eq", "value": a.severity})
    if a.status:
        flt.append({"field": "status", "expression": "eq", "value": a.status})
    body = search_body(a, flt)
    rows = c.paged("POST", "/api/v2/Alerts/search", body=body, limit=a.limit)
    return {"request": body, "count": len(rows), "alerts": rows}


def cmd_alert(c, a):
    out = {"alertId": a.id}
    for scope in a.scope:
        out[scope] = c.call("GET", "/api/v2/Alerts/%s" % urllib.parse.quote(a.id, safe=""), {"scope": scope})
    if a.entities:
        out["entities"] = c.call("GET", "/api/v2/Alerts/Entities/%s" % urllib.parse.quote(a.id, safe=""))
    return out


def simple_search(path, key):
    def run(c, a):
        body = search_body(a)
        rows = c.paged("POST", path, body=body, limit=a.limit)
        return {"request": body, "count": len(rows), key: rows}
    return run


def cmd_host(c, a):
    field = "mid" if a.id.isdigit() else ("primaryIpAddr" if re.fullmatch(r"[0-9.]+", a.id) else "hostname")
    body = search_body(a, [{"field": field, "expression": "eq", "value": a.id}])
    machines = c.paged("POST", "/api/v2/Entities/Machines/search", body=body, limit=50)
    if not machines:
        die("no machine online in the window for %s=%s (widen --since, max 7d)" % (field, a.id), 2)
    out = {"machines": machines}
    mids = sorted({str(m.get("mid")) for m in machines if m.get("mid") is not None})
    if mids:
        b2 = search_body(a, [{"field": "mid", "expression": "eq", "value": mids[0]}])
        out["details"] = c.paged("POST", "/api/v2/Entities/MachineDetails/search", body=b2, limit=50)
    return out


def cmd_vulns(c, a):
    flt = []
    if a.cve:
        flt.append({"field": "vulnId", "expression": "eq", "value": a.cve})
    if a.mid:
        flt.append({"field": "mid", "expression": "eq", "value": a.mid})
    if a.severity:
        flt.append({"field": "severity", "expression": "eq", "value": a.severity})
    body = search_body(a, flt)
    rows = c.paged("POST", "/api/v2/Vulnerabilities/Hosts/search", body=body, limit=a.limit)
    return {"request": body, "count": len(rows), "vulnerabilities": rows}


def cmd_compliance(c, a):
    body = search_body(a, extra={"dataset": a.dataset})
    rows = c.paged("POST", "/api/v2/Configs/ComplianceEvaluations/search", body=body, limit=a.limit)
    return {"request": body, "count": len(rows), "evaluations": rows}


def cmd_inventory(c, a):
    extra = {"csp": a.csp}
    flt = []
    if a.resource_type:
        flt.append({"field": "resourceType", "expression": "eq", "value": a.resource_type})
    body = search_body(a, flt, extra)
    rows = c.paged("POST", "/api/v2/Inventory/search", body=body, limit=a.limit)
    return {"request": body, "count": len(rows), "resources": rows}


def cmd_lql(c, a):
    start, end = window(a.since)
    text = a.query
    if text.startswith("@"):
        with open(text[1:], encoding="utf-8") as fh:
            text = fh.read()
    body = {"query": {"queryText": text},
            "arguments": [{"name": "StartTimeRange", "value": start}, {"name": "EndTimeRange", "value": end}],
            "options": {"limit": a.limit}}
    r = c.call("POST", "/api/v2/Queries/execute", body=body)
    rows = r.get("data") or []
    return {"window": [start, end], "count": len(rows), "rows": rows}


def cmd_datasources(c, a):
    if a.name:
        return c.call("GET", "/api/v2/Datasources/%s" % urllib.parse.quote(a.name, safe=""))
    return c.call("GET", "/api/v2/Datasources")


def cmd_policies(c, a):
    r = c.call("GET", "/api/v2/Policies")
    rows = r.get("data") or []
    if a.match:
        rx = re.compile(a.match, re.I)
        rows = [p for p in rows if rx.search(json.dumps(p))]
    return {"count": len(rows), "policies": rows}


def cmd_alert_action(c, a, action):
    path = "/api/v2/Alerts/%s/%s" % (urllib.parse.quote(a.id, safe=""), action)
    if action == "close":
        if a.reason == 0 and not a.comment:
            die("reason 0 (Other) requires --comment")
        body = {"reason": a.reason}
        if a.comment:
            body["comment"] = a.comment
    else:
        body = {"comment": a.comment}
    plan = {"action": action, "tier": "R*", "method": "POST", "endpoint": path, "body": body}
    if action == "close":
        plan["reason_text"] = CLOSE_REASONS[a.reason]
        plan["warning"] = "Irreversible: a closed alert cannot be reopened."
    if not a.execute or a.confirm != a.id:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires analyst approval, then --execute --confirm %s" % a.id
        return plan
    r = c.call("POST", path, body=body)
    return {"executed": True, "request": plan, "response": r,
            "verify": "run `alert %s --scope Timeline` and check the status/comment" % a.id}


def add_window(s, default="24h"):
    s.add_argument("--since", default=default, help="30m, 24h, 7d (max 7d)")
    s.add_argument("--filter", action="append", help="field:expression:value (repeatable), e.g. status:eq:Open")


def main():
    p = argparse.ArgumentParser(description="FortiCNAPP (Lacework API 2.0) helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="search alerts")
    add_window(s)
    s.add_argument("--severity", help="Critical | High | Medium | Low | Info")
    s.add_argument("--status", help="Open | In Progress | Closed")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("alert", help="alert details by alertId")
    s.add_argument("id")
    s.add_argument("--scope", action="append", default=None,
                   choices=["Details", "Investigation", "Events", "RelatedAlerts", "Integrations", "Timeline",
                            "ObservationTimeline"])
    s.add_argument("--entities", action="store_true", help="also fetch /Alerts/Entities/{id}")

    simple = {
        "events": ("/api/v2/Events/search", "events", "alert evidence / observations"),
        "machines": ("/api/v2/Entities/Machines/search", "machines", "agent machines online in the window"),
        "processes": ("/api/v2/Entities/Processes/search", "processes", "process entities"),
        "cmdlines": ("/api/v2/Entities/CommandLines/search", "command_lines", "command-line entities"),
        "file-hashes": ("/api/v2/Entities/NewFileHashes/search", "file_hashes", "new file hashes"),
        "container-vulns": ("/api/v2/Vulnerabilities/Containers/search", "vulnerabilities", "container image vulns"),
        "cloud-activities": ("/api/v2/CloudActivities/search", "activities", "cloud audit activities"),
        "audit-logs": ("/api/v2/AuditLogs/search", "audit_logs", "FortiCNAPP console audit logs"),
    }
    for name, (_, _, helptext) in simple.items():
        s = sub.add_parser(name, help=helptext)
        add_window(s)
        s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("host", help="machine by MID, hostname or primary IP (+ details)")
    s.add_argument("id")
    add_window(s, "7d")

    s = sub.add_parser("vulns", help="host vulnerabilities")
    add_window(s, "7d")
    s.add_argument("--cve")
    s.add_argument("--mid")
    s.add_argument("--severity", help="Critical | High | Medium | Low | Info")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("compliance", help="compliance evaluations (CSPM)")
    add_window(s)
    s.add_argument("--dataset", required=True, choices=["AwsCompliance", "AzureCompliance", "GcpCompliance",
                                                        "K8sCompliance"])
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("inventory", help="cloud resource inventory")
    add_window(s, "2d")
    s.add_argument("--csp", required=True, choices=["AWS", "Azure", "GCP"])
    s.add_argument("--resource-type", help="e.g. ec2:instance")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("lql", help="run an LQL query (text or @file.lql)")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("datasources", help="list LQL datasources, or one with its fields")
    s.add_argument("name", nargs="?")

    s = sub.add_parser("policies", help="list policies (detections)")
    s.add_argument("--match", help="regex over the policy JSON")

    s = sub.add_parser("comment", help="R*: comment on an alert (dry run unless --execute --confirm <alertId>)")
    s.add_argument("id")
    s.add_argument("--comment", required=True)
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")

    s = sub.add_parser("close", help="R*, IRREVERSIBLE: close an alert (dry run unless --execute --confirm <alertId>)")
    s.add_argument("id")
    s.add_argument("--reason", type=int, required=True, choices=sorted(CLOSE_REASONS),
                   help="; ".join("%d=%s" % kv for kv in CLOSE_REASONS.items()))
    s.add_argument("--comment")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")

    a = p.parse_args()
    if a.cmd == "alert" and not a.scope:
        a.scope = ["Details"]
    c = Client()
    handlers = {
        "alerts": cmd_alerts, "alert": cmd_alert, "host": cmd_host, "vulns": cmd_vulns,
        "compliance": cmd_compliance, "inventory": cmd_inventory, "lql": cmd_lql,
        "datasources": cmd_datasources, "policies": cmd_policies,
        "comment": lambda c_, a_: cmd_alert_action(c_, a_, "comment"),
        "close": lambda c_, a_: cmd_alert_action(c_, a_, "close"),
    }
    for name, (path, key, _) in simple.items():
        handlers[name] = simple_search(path, key)
    print(json.dumps(handlers[a.cmd](c, a), indent=2, default=str))


if __name__ == "__main__":
    main()
