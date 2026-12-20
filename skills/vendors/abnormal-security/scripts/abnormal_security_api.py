#!/usr/bin/env python3
"""abnormal_security_api.py - read-first Abnormal Security (Abnormal AI) REST API helper for blue-team agents.

Status: NOT tested against a live tenant. Paths, parameters and bodies confirmed in the official OpenAPI spec
v1.4.3 (https://app.swaggerhub.com/apis-docs/abnormal-security/abx/1.4.3, machine-readable:
https://api.swaggerhub.com/apis/abnormal-security/abx/1.4.3), checked 2026-12. Use --mock to get the
vendor's test data (header "Mock-Data: True") without touching real mail.

Environment:
  ABNORMAL_API_TOKEN           bearer token (portal: Settings > Integrations > Abnormal REST API), read profile
  ABNORMAL_BASE_URL            default https://api.abnormalplatform.com/v1 ; EU https://eu.rest.abnormalsecurity.com/v1
  ABNORMAL_RESPONSE_API_TOKEN  separate token for tier C/D actions (falls back to nothing: actions refuse to run)

Scopes: Abnormal tokens inherit the creating account's role (no per-token scopes documented, TODO-verify).

Tier D action `remediate` / `unremediate` (POST /threats/{id}) and R* `case-action` (POST /cases/{id}) print a
dry run unless BOTH --execute and --confirm <same id> are given.
Standard library only. Output: JSON on stdout, errors on stderr, non-zero exit on failure.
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

UA = "defensive-ai-agents-abnormal/1.0"
DEFAULT_BASE = "https://api.abnormalplatform.com/v1"
MOCK = False


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def to_dt(value):
    """'24h', '7d', '30m' or ISO 8601 -> aware datetime (UTC)."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return datetime.now(timezone.utc) - {"m": timedelta(minutes=n), "h": timedelta(hours=n),
                                              "d": timedelta(days=n)}[unit]
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        die(f"bad time value {value!r}: use 24h, 7d or ISO 8601")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def time_filter(key, since, until):
    f = f"{key} gte {iso(to_dt(since))}"
    if until:
        f += f" lte {iso(to_dt(until))}"
    return f


def base_url():
    url = os.environ.get("ABNORMAL_BASE_URL", DEFAULT_BASE).rstrip("/")
    if not url.startswith("https://"):
        die("ABNORMAL_BASE_URL must start with https://")
    return url


def token(response=False):
    name = "ABNORMAL_RESPONSE_API_TOKEN" if response else "ABNORMAL_API_TOKEN"
    t = os.environ.get(name)
    if not t:
        die(f"set {name}")
    return t


def request(method, path, params=None, body=None, response=False, retries=5):
    url = base_url() + path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": "Bearer " + token(response), "Accept": "application/json", "User-Agent": UA}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if MOCK:
        headers["Mock-Data"] = "True"
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                if not raw:
                    return {"status": resp.status}
                try:
                    return json.loads(raw)
                except ValueError:  # e.g. CSV from /employee/{email}/logins
                    return {"status": resp.status, "content_type": resp.headers.get("Content-Type"),
                            "body": raw.decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            if (e.code == 429 or e.code >= 500) and attempt < retries:
                ra = e.headers.get("Retry-After", "")
                wait = int(ra) if ra.isdigit() else 2 ** attempt
                print(f"HTTP {e.code}, retrying in {min(wait, 60)}s", file=sys.stderr)
                time.sleep(min(wait, 60))
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} {method} {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def paged(path, key, params, limit, page_size=100):
    """Follow pageNumber / nextPageNumber until absent or limit reached."""
    params = dict(params, pageSize=min(page_size, limit), pageNumber=1)
    out = []
    while len(out) < limit:
        data = request("GET", path, params)
        items = data.get(key, []) if isinstance(data, dict) else []
        out.extend(items)
        nxt = data.get("nextPageNumber") if isinstance(data, dict) else None
        if not nxt or not items:
            break
        params["pageNumber"] = nxt
    return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def q(v):
    return urllib.parse.quote(v, safe="")


def gated(a, target, method, path, body, capability, tier):
    plan = {"capability": capability, "tier": tier, "method": method, "url": base_url() + path,
            "body": body, "target": target}
    if not a.execute or a.confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm <same id> after human approval.")
        emit(plan)
        return
    result = request(method, path, body=body, response=True)
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(), result=result,
                verify="poll the returned status_url / action_id (threat-action or case-action-status)")
    emit(plan)


def main():
    global MOCK
    p = argparse.ArgumentParser(description="Abnormal Security read-first API helper (JSON output).")
    p.add_argument("--mock", action="store_true", help="send 'Mock-Data: True' (vendor test data)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("threats", help="GET /threats (threat IDs in a time window)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--time-key", default="receivedTime", choices=["receivedTime", "latestTimeRemediated"])
    s.add_argument("--source", choices=["all", "attacks", "borderline", "spam"])
    s.add_argument("--sender")
    s.add_argument("--recipient")
    s.add_argument("--subject")
    s.add_argument("--attack-type", help='e.g. "Social Engineering (BEC)"')
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("threat", help="GET /threats/{id} (messages of a threat campaign)")
    s.add_argument("id")
    s.add_argument("--limit", type=int, default=1000, help="max messages")
    for name, suffix in [("threat-links", "links"), ("threat-attachments", "attachments")]:
        s = sub.add_parser(name, help=f"GET /threats/{{id}}/{suffix}")
        s.add_argument("id")
    s = sub.add_parser("threat-action", help="GET /threats/{id}/actions/{action_id} (remediation status)")
    s.add_argument("id")
    s.add_argument("action_id")

    s = sub.add_parser("search", help="POST /search (all mail, not only threats)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--source", default="abnormal", choices=["abnormal", "quarantine"])
    for f in ["sender-email", "sender-name", "recipient-email", "subject", "attachment-name",
              "attachment-md5-hash", "internet-message-id", "body-link", "sender-ip", "judgement"]:
        s.add_argument("--" + f)
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("remediation-history", help="GET /messages/{id}/remediation_history")
    s.add_argument("message_id")

    s = sub.add_parser("cases", help="GET /cases (ATO cases, filter on lastModifiedTime)")
    s.add_argument("--since", default="7d")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=500)
    for name, suffix in [("case", ""), ("case-analysis", "/analysis")]:
        s = sub.add_parser(name, help=f"GET /cases/{{id}}{suffix}")
        s.add_argument("id")

    s = sub.add_parser("clicks", help="GET /url-rewrite/clicked-events")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--recipient")
    s.add_argument("--event-type", choices=["Click", "Clickthrough"])
    s.add_argument("--limit", type=int, default=500)

    for name, suffix in [("employee", ""), ("employee-identity", "/identity"), ("employee-logins", "/logins")]:
        s = sub.add_parser(name, help=f"GET /employee/{{email}}{suffix}")
        s.add_argument("email")

    s = sub.add_parser("campaigns", help="GET /abusecampaigns (AI Security Mailbox)")
    s.add_argument("--since", default="7d")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("campaign", help="GET /abusecampaigns/{id}")
    s.add_argument("id")

    s = sub.add_parser("vendor-cases", help="GET /vendor-cases (filter keys firstObservedTime, lastModifiedTime)")
    s.add_argument("--filter", help='e.g. "lastModifiedTime gte 2026-12-01T00:00:00Z"')
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("audit", help="GET /auditlogs (Abnormal portal audit, 90 days)")
    s.add_argument("--since", default="7d")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=500)

    for name, action in [("remediate", "remediate"), ("unremediate", "unremediate")]:
        s = sub.add_parser(name, help=f"tier D: POST /threats/{{id}} action={action} (dry run by default)")
        s.add_argument("id", help="threatId")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", help="must equal the threat id")

    s = sub.add_parser("case-action", help="R*: POST /cases/{id} (dry run by default)")
    s.add_argument("id")
    s.add_argument("action", choices=["action_required", "acknowledge_resolved", "acknowledge_in_progress",
                                      "acknowledge_not_an_attack"])
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the case id")

    a = p.parse_args()
    MOCK = a.mock

    if a.cmd == "threats":
        params = {"filter": time_filter(a.time_key, a.since, a.until)}
        for k, v in [("source", a.source), ("sender", a.sender), ("recipient", a.recipient),
                     ("subject", a.subject), ("attackType", a.attack_type)]:
            if v:
                params[k] = v
        emit(paged("/threats", "threats", params, a.limit))
    elif a.cmd == "threat":
        data = request("GET", f"/threats/{q(a.id)}", {"pageSize": 100, "pageNumber": 1})
        msgs = list(data.get("messages", []))
        nxt = data.get("nextPageNumber")
        while nxt and len(msgs) < a.limit:
            page = request("GET", f"/threats/{q(a.id)}", {"pageSize": 100, "pageNumber": nxt})
            msgs.extend(page.get("messages", []))
            nxt = page.get("nextPageNumber") if page.get("messages") else None
        data["messages"] = msgs[:a.limit]
        data.pop("nextPageNumber", None)
        emit(data)
    elif a.cmd == "threat-links":
        emit(request("GET", f"/threats/{q(a.id)}/links"))
    elif a.cmd == "threat-attachments":
        emit(request("GET", f"/threats/{q(a.id)}/attachments"))
    elif a.cmd == "threat-action":
        emit(request("GET", f"/threats/{q(a.id)}/actions/{q(a.action_id)}"))
    elif a.cmd == "search":
        filters = {"start_time": iso(to_dt(a.since)),
                   "end_time": iso(to_dt(a.until)) if a.until else iso(datetime.now(timezone.utc))}
        for f in ["sender_email", "sender_name", "recipient_email", "subject", "attachment_name",
                  "attachment_md5_hash", "internet_message_id", "body_link", "sender_ip", "judgement"]:
            v = getattr(a, f)
            if v:
                filters[f] = v
        body = {"source": a.source, "filters": filters}
        out, page = [], 1
        while len(out) < a.limit:
            data = request("POST", "/search", {"pageNumber": page, "pageSize": min(100, a.limit)}, body=body)
            out.extend(data.get("results", []))
            page = data.get("nextPageNumber")
            if not page or not data.get("results"):
                break
        emit(out[:a.limit])
    elif a.cmd == "remediation-history":
        emit(request("GET", f"/messages/{q(a.message_id)}/remediation_history"))
    elif a.cmd == "cases":
        emit(paged("/cases", "cases", {"filter": time_filter("lastModifiedTime", a.since, a.until)}, a.limit))
    elif a.cmd == "case":
        emit(request("GET", f"/cases/{q(a.id)}"))
    elif a.cmd == "case-analysis":
        emit(request("GET", f"/cases/{q(a.id)}/analysis"))
    elif a.cmd == "clicks":
        params = {"start": int(to_dt(a.since).timestamp()), "limit": min(100, a.limit)}
        if a.until:
            params["end"] = int(to_dt(a.until).timestamp())
        if a.recipient:
            params["recipient"] = a.recipient
        if a.event_type:
            params["event_type"] = a.event_type
        out = []
        while len(out) < a.limit:
            data = request("GET", "/url-rewrite/clicked-events", params)
            items = data.get("data", [])
            out.extend(items)
            nxt = ((data.get("metadata") or {}).get("pagination") or {}).get("nextOffset")
            if not nxt or not items:
                break
            params["offset"] = nxt
        emit(out[:a.limit])
    elif a.cmd in ("employee", "employee-identity", "employee-logins"):
        suffix = {"employee": "", "employee-identity": "/identity", "employee-logins": "/logins"}[a.cmd]
        emit(request("GET", f"/employee/{q(a.email)}{suffix}"))
    elif a.cmd == "campaigns":
        emit(paged("/abusecampaigns", "campaigns",
                   {"filter": time_filter("lastReportedTime", a.since, a.until)}, a.limit))  # keys: lastReportedTime, receivedTime
    elif a.cmd == "campaign":
        emit(request("GET", f"/abusecampaigns/{q(a.id)}"))
    elif a.cmd == "vendor-cases":
        emit(paged("/vendor-cases", "vendorCases", {"filter": a.filter} if a.filter else {}, a.limit))
    elif a.cmd == "audit":
        emit(paged("/auditlogs", "auditLogs", {"filter": time_filter("timestamp", a.since, a.until)}, a.limit))
    elif a.cmd in ("remediate", "unremediate"):
        gated(a, a.id, "POST", f"/threats/{q(a.id)}", {"action": a.cmd}, "email.purge", "D")
    elif a.cmd == "case-action":
        gated(a, a.id, "POST", f"/cases/{q(a.id)}", {"action": a.action}, "case.update", "R*")


if __name__ == "__main__":
    main()
