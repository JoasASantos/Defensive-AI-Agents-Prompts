#!/usr/bin/env python3
"""Cortex XSOAR 8 read-mostly API helper for blue-team agents.

Status: NOT tested against a live tenant. Endpoints taken from the official XSOAR 8 API reference:
  https://cortex-docs.paloaltonetworks.com/xsoar-8-api  (checked 2026-12)
Python 3 standard library only.

Environment:
  XSOAR_API_URL      https://api-<fqdn>   (XSOAR 8; note the "api-" prefix)
  XSOAR_API_KEY      API key (read-only role recommended)
  XSOAR_API_KEY_ID   API key ID (sent as x-xdr-auth-id)
  XSOAR_RESPONSE_API_KEY / XSOAR_RESPONSE_API_KEY_ID  optional separate key used only by `run-command --execute`
Required role: read access to Incidents, Indicators, Playbooks. `run-command` needs War Room command execution.

Read subcommands:
  incidents [--query Q] [--since 24h] [--status active] [--severity high] [--limit 100]
  incident <id>            full incident (load)
  investigation <id>       investigation with War Room entries
  workplan <id>            playbook work plan of an incident
  indicators --query Q [--limit 100]
  playbooks [--query Q]
Response (tier C, dry-run unless --execute and --confirm <incident_id>):
  run-command <incident_id> "<!command args>"   runs a War Room command via entry/execute/sync
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request

PREFIX = "/xsoar/public/v1"
SEVERITY = {"unknown": 0, "info": 0.5, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATUS = {"pending": 0, "active": 1, "closed": 2, "archived": 3}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def creds(response=False):
    url = os.environ.get("XSOAR_API_URL", "").rstrip("/")
    key = os.environ.get("XSOAR_RESPONSE_API_KEY" if response else "XSOAR_API_KEY") or os.environ.get("XSOAR_API_KEY")
    kid = os.environ.get("XSOAR_RESPONSE_API_KEY_ID" if response else "XSOAR_API_KEY_ID") or os.environ.get("XSOAR_API_KEY_ID")
    if not url or not key or not kid:
        die("Set XSOAR_API_URL, XSOAR_API_KEY and XSOAR_API_KEY_ID")
    return url, key, kid


def call(method, path, body=None, response=False, retries=5):
    url, key, kid = creds(response)
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url + PREFIX + path, data=data, method=method)
        req.add_header("Authorization", key)
        req.add_header("x-xdr-auth-id", str(kid))
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503) and attempt < retries - 1:
                wait = int(e.headers.get("Retry-After", 0) or 2 ** attempt)
                time.sleep(min(wait, 60))
                continue
            die("HTTP %s on %s %s: %s" % (e.code, method, path, e.read()[:500].decode(errors="replace")))
        except urllib.error.URLError as e:
            die("Connection error: %s" % e.reason)
    die("Retries exhausted")


def since_to_iso(s):
    unit = s[-1]
    n = int(s[:-1])
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}.get(unit)
    if delta is None:
        die("--since must look like 30m, 24h or 7d")
    return (dt.datetime.now(dt.timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_incidents(a):
    flt = {"size": min(a.limit, 100), "page": 0, "sort": [{"field": "created", "asc": False}]}
    if a.query:
        flt["query"] = a.query  # NOTE: query overrides all other filter fields
    else:
        if a.since:
            flt["fromDate"] = since_to_iso(a.since)
        if a.status:
            flt["status"] = [STATUS[a.status]]
        if a.severity:
            flt["level"] = [SEVERITY[a.severity]]
    out, total = [], None
    while len(out) < a.limit:
        res = call("POST", "/incidents/search", {"filter": flt})
        batch = res.get("data") or []
        total = res.get("total", total)
        out.extend(batch)
        if len(batch) < flt["size"]:
            break
        flt["page"] += 1
    return {"total": total, "count": len(out[: a.limit]), "incidents": out[: a.limit]}


def cmd_indicators(a):
    res = call("POST", "/indicators/search", {"query": a.query, "size": min(a.limit, 10000)})
    return {"total": res.get("total"), "indicators": res.get("iocObjects") or []}


def cmd_run_command(a):
    plan = {"action": "xsoar.entry_execute_sync", "tier": "C", "incident_id": a.incident_id, "command": a.command}
    if not a.execute or a.confirm != a.incident_id:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Re-run with --execute --confirm %s after human approval." % a.incident_id
        return plan
    res = call("POST", "/entry/execute/sync", {"investigationId": a.incident_id, "data": a.command}, response=True)
    return {"executed": True, "plan": plan, "result": res}


def main():
    p = argparse.ArgumentParser(description="Cortex XSOAR 8 API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("incidents")
    s.add_argument("--query")
    s.add_argument("--since")
    s.add_argument("--status", choices=list(STATUS))
    s.add_argument("--severity", choices=list(SEVERITY))
    s.add_argument("--limit", type=int, default=100)
    for name in ("incident", "investigation", "workplan"):
        sub.add_parser(name).add_argument("id")
    s = sub.add_parser("indicators")
    s.add_argument("--query", required=True)
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("playbooks").add_argument("--query", default="")
    s = sub.add_parser("run-command")
    s.add_argument("incident_id")
    s.add_argument("command", help='War Room command, e.g. "!core-isolate-endpoint endpoint_id=..."')
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    a = p.parse_args()

    if a.cmd == "incidents":
        out = cmd_incidents(a)
    elif a.cmd == "incident":
        out = call("GET", "/incident/load/%s" % a.id)
    elif a.cmd == "investigation":
        out = call("POST", "/investigation/%s" % a.id, {})
    elif a.cmd == "workplan":
        out = call("GET", "/investigation/%s/workplan" % a.id)
    elif a.cmd == "indicators":
        out = cmd_indicators(a)
    elif a.cmd == "playbooks":
        out = call("POST", "/playbook/search", {"query": a.query})
    else:
        out = cmd_run_command(a)
    json.dump(out, sys.stdout, indent=2, default=str)
    print()


if __name__ == "__main__":
    main()
