#!/usr/bin/env python3
"""Recorded Future API CLI for blue-team agents (read-only by default).

Status: not tested against a live tenant. Standard library only.
Auth: env RF_API_TOKEN (header X-RFToken). Optional RF_API_BASE (default https://api.recordedfuture.com).
Entitlements: Connect/enrichment, Alerts, Playbook Alerts, SOAR, Identity, Lists modules as licensed.
Docs: https://docs.recordedfuture.com/reference/get-started
      https://api.recordedfuture.com/alert/openapi
Write subcommands (list-add, list-remove) only print the planned request unless both
--execute and --confirm <entity-id> are given.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("RF_API_BASE", "https://api.recordedfuture.com").rstrip("/")
PREFIX = {"ip": "ip:", "domain": "idn:", "hash": "hash:", "url": "url:", "vulnerability": ""}
DEFAULT_FIELDS = "entity,risk,aiInsights,links,intelCard"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def request(method, path, params=None, body=None, retries=5):
    token = os.environ.get("RF_API_TOKEN")
    if not token:
        die("RF_API_TOKEN is not set")
    url = BASE + path
    if params:
        clean = {k: v for k, v in params.items() if v is not None}
        if clean:
            url += "?" + urllib.parse.urlencode(clean)
    data = json.dumps(body).encode() if body is not None else None
    headers = {"X-RFToken": token, "Accept": "application/json", "User-Agent": "defensive-ai-agents/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    delay = 2
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP 429, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            if e.code == 404:
                return {"found": False, "status": 404, "path": path}
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} on {method} {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"Network error: {e.reason}")
    die("Retries exhausted")


def since_range(since):
    m = re.fullmatch(r"(\d+)([hd])", since or "")
    if not m:
        die("--since must look like 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    now = dt.datetime.now(dt.timezone.utc)
    start = now - (dt.timedelta(hours=n) if unit == "h" else dt.timedelta(days=n))
    return start, now


def entity_id(etype, value):
    pre = PREFIX[etype]
    return value if (not pre or value.startswith(pre)) else pre + value


def cmd_lookup(a):
    eid = urllib.parse.quote(entity_id(a.type, a.value), safe="")
    return request("GET", f"/v2/{a.type}/{eid}", {"fields": a.fields})


def cmd_search(a):
    return request("GET", f"/v2/{a.type}/search",
                   {"riskScore": a.risk_score, "limit": a.limit, "fields": a.fields})


def gather_iocs(a):
    body = {}
    for t in ("ip", "domain", "hash", "url", "vulnerability"):
        vals = getattr(a, t) or []
        if vals:
            body[t] = vals
    if a.file:
        with open(a.file) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and ":" in line:
                    t, v = line.split(":", 1)
                    if t in PREFIX:
                        body.setdefault(t, []).append(v.strip())
    total = sum(len(v) for v in body.values())
    if not total:
        die("No IOCs given")
    if total > 1000:
        die("SOAR endpoints accept at most 1000 IOCs per call; split the input")
    return body


def cmd_enrich(a):
    return request("POST", "/soar/v3/enrichment", body=gather_iocs(a))


def cmd_triage(a):
    return request("POST", "/soar/v3/triage/contexts/" + urllib.parse.quote(a.context), body=gather_iocs(a))


def cmd_alerts(a):
    start, end = since_range(a.since)
    trig = f"[{start:%Y-%m-%d},{end:%Y-%m-%d}]"
    out, offset = [], 0
    while len(out) < a.limit and offset < 1000:
        size = min(100, a.limit - len(out), 1000 - offset)
        r = request("GET", "/alert/v3", {"triggered": trig, "statusInPortal": a.status, "alertRule": a.rule,
                                         "limit": size, "from": offset, "direction": "desc"})
        page = r.get("data") or []
        out += page
        offset += len(page)
        if len(page) < size:
            break
    return {"triggered": trig, "count": len(out), "data": out[: a.limit],
            "note": "limit+from is capped at 1000 by the API; narrow --since for more"}


def cmd_alert(a):
    return request("GET", "/alert/v3/" + urllib.parse.quote(a.id))


def cmd_playbook_alerts(a):
    body = {"limit": min(a.limit, 100), "order_by": "created", "direction": "desc"}
    if a.status:
        body["statuses"] = a.status
    if a.category:
        body["category"] = a.category
    if a.priority:
        body["priority"] = a.priority
    if a.since:
        start, end = since_range(a.since)
        body["created_range"] = {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "until": end.strftime("%Y-%m-%dT%H:%M:%SZ")}
    out = []
    while len(out) < a.limit:
        r = request("POST", "/playbook-alert/search", body=body)
        page = r.get("data") or []
        out += page
        nxt = r.get("next_offset")
        if not page or not nxt:
            break
        body["offset"] = nxt
    return {"count": len(out), "data": out[: a.limit]}


def cmd_playbook_alert(a):
    return request("GET", "/playbook-alert/common/" + urllib.parse.quote(a.id))


def cmd_identity(a):
    body = {"domains": a.domain, "limit": min(a.limit, 500)}
    out = []
    while len(out) < a.limit:
        r = request("POST", "/identity/credentials/search", body=body)
        page = r.get("identities") or []
        out += page
        nxt = r.get("next_offset")
        if not page or not nxt:
            break
        body["offset"] = nxt
    # Never print secrets: strip password-like keys recursively.
    return {"count": len(out), "identities": redact(out[: a.limit])}


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED:secret]" if re.search(r"pass|secret|cookie|token", k, re.I) and isinstance(v, (str, int))
                    else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def cmd_lists(a):
    return request("POST", "/list/search", body={"name": a.name, "limit": a.limit} if a.name else {"limit": a.limit})


def list_change(a, op):
    path = f"/list/{urllib.parse.quote(a.list_id, safe=':')}/entity/{op}"
    body = {"entity": {"id": a.entity}}
    if op == "add" and a.note:
        body["context"] = {"note": a.note}
    plan = {"dry_run": True, "method": "POST", "path": path, "body": body,
            "tier": "R* (C if the list feeds blocking)", "rollback": "list-remove" if op == "add" else "list-add"}
    if not a.execute:
        return plan
    if a.confirm != a.entity:
        die(f"--confirm must equal the entity id ({a.entity}) to execute")
    return {"executed": True, "path": path, "response": request("POST", path, body=body)}


def main():
    p = argparse.ArgumentParser(description="Recorded Future API client (JSON to stdout)")
    s = p.add_subparsers(dest="cmd", required=True)
    types = list(PREFIX)

    x = s.add_parser("lookup", help="GET /v2/{type}/{id}")
    x.add_argument("type", choices=types); x.add_argument("value")
    x.add_argument("--fields", default=DEFAULT_FIELDS); x.set_defaults(f=cmd_lookup)

    x = s.add_parser("search", help="GET /v2/{type}/search (e.g. --risk-score '[90,99]')")
    x.add_argument("type", choices=types); x.add_argument("--risk-score", default="[90,99]")
    x.add_argument("--limit", type=int, default=100); x.add_argument("--fields", default="entity,risk")
    x.set_defaults(f=cmd_search)

    for name, fn, hlp in (("enrich", cmd_enrich, "POST /soar/v3/enrichment (<=1000 IOCs)"),
                          ("triage", cmd_triage, "POST /soar/v3/triage/contexts/{context}")):
        x = s.add_parser(name, help=hlp)
        if name == "triage":
            x.add_argument("context", choices=["malware", "phishing", "c2"])
        for t in types:
            x.add_argument("--" + t, action="append")
        x.add_argument("--file", help="lines like ip:1.2.3.4 / domain:evil.example / hash:<sha256>")
        x.set_defaults(f=fn)

    x = s.add_parser("alerts", help="GET /alert/v3 (classic alerts)")
    x.add_argument("--since", default="24h"); x.add_argument("--status", help="statusInPortal, e.g. New")
    x.add_argument("--rule", help="alert rule id"); x.add_argument("--limit", type=int, default=100)
    x.set_defaults(f=cmd_alerts)

    x = s.add_parser("alert", help="GET /alert/v3/{id}"); x.add_argument("id"); x.set_defaults(f=cmd_alert)

    x = s.add_parser("playbook-alerts", help="POST /playbook-alert/search")
    x.add_argument("--status", action="append", choices=["New", "InProgress", "Dismissed", "Resolved"])
    x.add_argument("--category", action="append"); x.add_argument("--priority", action="append")
    x.add_argument("--since"); x.add_argument("--limit", type=int, default=50)
    x.set_defaults(f=cmd_playbook_alerts)

    x = s.add_parser("playbook-alert", help="GET /playbook-alert/common/{id}"); x.add_argument("id")
    x.set_defaults(f=cmd_playbook_alert)

    x = s.add_parser("identity", help="POST /identity/credentials/search (passwords redacted)")
    x.add_argument("--domain", action="append", required=True); x.add_argument("--limit", type=int, default=100)
    x.set_defaults(f=cmd_identity)

    x = s.add_parser("lists", help="POST /list/search"); x.add_argument("--name"); x.add_argument("--limit", type=int, default=50)
    x.set_defaults(f=cmd_lists)

    for op in ("add", "remove"):
        x = s.add_parser("list-" + op, help=f"POST /list/{{id}}/entity/{op} (dry run unless --execute --confirm)")
        x.add_argument("list_id"); x.add_argument("--entity", required=True, help="RF id, e.g. idn:evil.example")
        x.add_argument("--note"); x.add_argument("--execute", action="store_true"); x.add_argument("--confirm")
        x.set_defaults(f=lambda a, op=op: list_change(a, op))

    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
