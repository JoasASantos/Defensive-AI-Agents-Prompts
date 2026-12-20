#!/usr/bin/env python3
"""Cortex XDR / XSIAM public API helper for blue-team agents (Python 3 standard library only).

Status: NOT tested against a live tenant. Endpoints and request shapes come from the official docs:
  https://cortex-docs.paloaltonetworks.com/xdr-3-api/get-started-with-cortex-xdr-apis
  https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/  (incident-management,
  endpoint-management, response-action, xql-query, audit-log)

Environment:
  CORTEX_API_URL     https://api-<fqdn>      (from "View Examples" on the API key)
  CORTEX_API_KEY     API key (never printed)
  CORTEX_API_KEY_ID  API key ID (x-xdr-auth-id)
  CORTEX_AUTH_TYPE   standard (default) | advanced   (advanced = nonce + timestamp SHA-256, replay-resistant)

Required role: Viewer (or Custom view-only) for read subcommands. Response subcommands
(isolate, unisolate, blocklist-hash) need a SEPARATE key with only those response permissions.

Read-only by default. Response subcommands only print the request unless BOTH
  --execute and --confirm "<exact target>" are given.

Examples:
  palo_alto_cortex_xdr_api.py incidents --since 24h --status new
  palo_alto_cortex_xdr_api.py alerts --since 6h --severity high --limit 200
  palo_alto_cortex_xdr_api.py endpoints --hostname WS-0142
  palo_alto_cortex_xdr_api.py xql 'dataset = xdr_data | filter event_type = ENUM.PROCESS | limit 10' --since 24h
  palo_alto_cortex_xdr_api.py isolate <endpoint_id> --incident-id 123 --execute --confirm <endpoint_id>
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import string
import sys
import time
import urllib.error
import urllib.request

PAGE = 100          # documented max result window for search_from/search_to
MAX_RETRIES = 6


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def env(name, required=True):
    val = os.environ.get(name, "").strip()
    if required and not val:
        die(f"environment variable {name} is not set")
    return val


def parse_since(value):
    """'24h', '7d', '30m' -> epoch ms for now - value."""
    m = re.fullmatch(r"(\d+)([smhd])", value or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return int((time.time() - int(m.group(1)) * mult) * 1000), int(m.group(1)) * mult * 1000


def auth_headers():
    key = env("CORTEX_API_KEY")
    key_id = env("CORTEX_API_KEY_ID")
    mode = os.environ.get("CORTEX_AUTH_TYPE", "standard").lower()
    headers = {"x-xdr-auth-id": key_id, "Content-Type": "application/json", "Accept": "application/json"}
    if mode == "advanced":
        nonce = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
        ts = str(int(time.time()) * 1000)
        headers.update({
            "x-xdr-timestamp": ts,
            "x-xdr-nonce": nonce,
            "Authorization": hashlib.sha256(f"{key}{nonce}{ts}".encode()).hexdigest(),
        })
    else:
        headers["Authorization"] = key
    return headers


def call(path, request_data):
    base = env("CORTEX_API_URL").rstrip("/")
    if not base.startswith("https://"):
        die("CORTEX_API_URL must start with https://")
    body = json.dumps({"request_data": request_data}).encode()
    delay = 2
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(base + path, data=body, headers=auth_headers(), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < MAX_RETRIES - 1:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"rate limited (429), retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            detail = e.read().decode(errors="replace")[:500]
            die(f"HTTP {e.code} on {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"connection error on {path}: {e.reason}")
    die(f"giving up on {path} after {MAX_RETRIES} attempts")


def first_list(reply, preferred):
    if isinstance(reply, dict):
        if isinstance(reply.get(preferred), list):
            return reply[preferred]
        for v in reply.values():
            if isinstance(v, list):
                return v
    return reply if isinstance(reply, list) else []


def paged(path, filters, key, limit, sort=None):
    out, start = [], 0
    while len(out) < limit:
        rd = {"filters": filters, "search_from": start, "search_to": start + min(PAGE, limit - len(out))}
        if sort:
            rd["sort"] = sort
        reply = call(path, rd).get("reply", {})
        items = first_list(reply, key)
        out.extend(items)
        total = reply.get("total_count") if isinstance(reply, dict) else None
        start += len(items)
        if not items or (total is not None and start >= int(total)):
            break
    return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


# ---------- read subcommands ----------

def cmd_incidents(a):
    filters = []
    if a.since:
        filters.append({"field": "modification_time" if a.modified else "creation_time",
                        "operator": "gte", "value": parse_since(a.since)[0]})
    if a.status:
        filters.append({"field": "status", "operator": "eq", "value": a.status})
    emit(paged("/public_api/v1/incidents/get_incidents", filters, "incidents", a.limit,
               {"field": "creation_time", "keyword": "desc"}))


def cmd_incident(a):
    emit(call("/public_api/v1/incidents/get_incident_extra_data",
              {"incident_id": a.incident_id, "alerts_limit": a.alerts_limit}).get("reply"))


def cmd_alerts(a):
    filters = []
    if a.since:
        filters.append({"field": "creation_time", "operator": "gte", "value": parse_since(a.since)[0]})
    if a.severity:
        filters.append({"field": "severity", "operator": "in", "value": a.severity.split(",")})
    if a.alert_id:
        filters.append({"field": "alert_id_list", "operator": "in", "value": [int(x) if x.isdigit() else x for x in a.alert_id.split(",")]})
    emit(paged("/public_api/v1/alerts/get_alerts", filters, "alerts", a.limit,
               {"field": "creation_time", "keyword": "desc"}))


def cmd_endpoints(a):
    filters = []
    if a.hostname:
        filters.append({"field": "hostname", "operator": "in", "value": [a.hostname]})
    if a.ip:
        filters.append({"field": "ip_list", "operator": "in", "value": [a.ip]})
    if a.endpoint_id:
        filters.append({"field": "endpoint_id_list", "operator": "in", "value": [a.endpoint_id]})
    if a.status:
        filters.append({"field": "endpoint_status", "operator": "eq", "value": a.status})
    if a.isolated:
        filters.append({"field": "isolate", "operator": "eq", "value": "isolated"})
    emit(paged("/public_api/v1/endpoints/get_endpoint", filters, "endpoints", a.limit))


def cmd_xql(a):
    _, rel = parse_since(a.since)
    rd = {"query": a.query, "timeframe": {"relativeTime": rel}}
    if a.tenant:
        rd["tenants"] = a.tenant
    query_id = call("/public_api/v1/xql/start_xql_query", rd).get("reply")
    if not query_id:
        die("start_xql_query returned no query id")
    deadline = time.time() + a.timeout
    while True:
        reply = call("/public_api/v1/xql/get_query_results",
                     {"query_id": query_id, "pending_flag": True, "limit": a.limit, "format": "json"}).get("reply", {})
        status = reply.get("status")
        if status == "PENDING":
            if time.time() > deadline:
                die(f"XQL query {query_id} still PENDING after {a.timeout}s")
            time.sleep(3)
            continue
        if status != "SUCCESS":
            die(f"XQL query {query_id} ended with status {status}: {json.dumps(reply)[:500]}")
        results = reply.get("results", {})
        if results.get("stream_id"):
            print(f"note: more than 1000 results; stream_id={results['stream_id']} "
                  "(use get_query_results_stream, or narrow the query)", file=sys.stderr)
        emit({"query_id": query_id, "number_of_results": reply.get("number_of_results"),
              "remaining_quota": reply.get("remaining_quota"), "data": results.get("data", [])})
        return


def cmd_quota(a):
    emit(call("/public_api/v1/xql/get_quota", {}).get("reply"))


def cmd_audit(a):
    filters = [{"field": "timestamp", "operator": "gte", "value": parse_since(a.since)[0]}]
    emit(paged("/public_api/v1/audits/management_logs", filters, "data", a.limit))  # default sort: newest first


def cmd_action_status(a):
    emit(call("/public_api/v1/actions/get_action_status", {"group_action_id": a.group_action_id}).get("reply"))


# ---------- response subcommands (tier C, gated) ----------

def gated(a, target, path, rd):
    plan = {"tier": "C", "endpoint": path, "request_data": rd, "target": target}
    if not a.execute or a.confirm != target:
        plan["executed"] = False
        plan["how_to_execute"] = f'add --execute --confirm "{target}" after human approval'
        emit(plan)
        return
    reply = call(path, rd)
    plan["executed"] = True
    plan["reply"] = reply.get("reply", reply)
    plan["verify"] = "run action-status <action_id> and endpoints --endpoint-id <id> to confirm the final state"
    emit(plan)


def cmd_isolate(a):
    rd = {"endpoint_id": a.endpoint_id}
    if a.incident_id:
        rd["incident_id"] = a.incident_id
    gated(a, a.endpoint_id, "/public_api/v1/endpoints/isolate", rd)


def cmd_unisolate(a):
    rd = {"endpoint_id": a.endpoint_id}
    if a.incident_id:
        rd["incident_id"] = a.incident_id
    gated(a, a.endpoint_id, "/public_api/v1/endpoints/unisolate", rd)


def cmd_blocklist(a):
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", a.sha256):
        die("blocklist-hash expects a SHA-256")
    rd = {"hash_list": [a.sha256.lower()], "comment": a.comment}
    if a.incident_id:
        rd["incident_id"] = a.incident_id
    gated(a, a.sha256.lower(), "/public_api/v1/hash_exceptions/blocklist", rd)


def main():
    p = argparse.ArgumentParser(description="Cortex XDR/XSIAM API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("incidents", help="list incidents (cases)")
    s.add_argument("--since", default="24h")
    s.add_argument("--modified", action="store_true", help="filter on modification_time instead of creation_time")
    s.add_argument("--status", help="e.g. new, under_investigation, resolved_true_positive")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_incidents)

    s = sub.add_parser("incident", help="incident with alerts and artifacts (10 req/min limit)")
    s.add_argument("incident_id")
    s.add_argument("--alerts-limit", type=int, default=100)
    s.set_defaults(fn=cmd_incident)

    s = sub.add_parser("alerts", help="list alerts (issues)")
    s.add_argument("--since", default="24h")
    s.add_argument("--severity", help="comma list: low,medium,high,critical")
    s.add_argument("--alert-id", help="comma list of alert IDs")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("endpoints", help="find endpoints (get_endpoint)")
    s.add_argument("--hostname")
    s.add_argument("--ip")
    s.add_argument("--endpoint-id")
    s.add_argument("--status", help="connected, disconnected, lost, uninstalled")
    s.add_argument("--isolated", action="store_true")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_endpoints)

    s = sub.add_parser("xql", help="run an XQL query and wait for results (max 1000 rows)")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=300)
    s.add_argument("--tenant", action="append", help="MSSP child tenant ID (repeatable)")
    s.set_defaults(fn=cmd_xql)

    s = sub.add_parser("quota", help="XQL quota and concurrency")
    s.set_defaults(fn=cmd_quota)

    s = sub.add_parser("audit", help="Cortex management audit log")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("action-status", help="status of an isolate/scan/quarantine action")
    s.add_argument("group_action_id")
    s.set_defaults(fn=cmd_action_status)

    for name, fn, helptext in (("isolate", cmd_isolate, "TIER C: isolate an endpoint"),
                               ("unisolate", cmd_unisolate, "TIER C: release an endpoint")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("endpoint_id")
        s.add_argument("--incident-id")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default="")
        s.set_defaults(fn=fn)

    s = sub.add_parser("blocklist-hash", help="TIER C: add a SHA-256 to the block list")
    s.add_argument("sha256")
    s.add_argument("--comment", required=True, help="ticket/case reference and reason")
    s.add_argument("--incident-id")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    s.set_defaults(fn=cmd_blocklist)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
