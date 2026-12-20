#!/usr/bin/env python3
"""mimecast_api.py: CLI for the Mimecast Email Security API 2.0 (blue-team agents). Read-only by default.

Status: NOT tested against a live tenant. Endpoint paths and request fields come from the Mimecast endpoint
reference (integrations.mimecast.com, now served from https://developer.services.mimecast.com) as reproduced in
vendor integration docs (Rapid7 InsightIDR, Swimlane connector schema). Checked 2026-12. See references/api.md.

Auth: OAuth 2.0 client credentials against an API 2.0 application.
  MIMECAST_CLIENT_ID, MIMECAST_CLIENT_SECRET   (required)
  MIMECAST_BASE_URL   (optional; default https://api.services.mimecast.com;
                       data residency: https://uk-api.services.mimecast.com, https://us-api.services.mimecast.com)
Role permissions (read): Monitoring > URL Protection / Attachment Protection / Impersonation Protection: Read,
  Message Tracking: Read, Threat Remediation: Read.  block-sender additionally needs Managed Senders edit rights;
  use a SEPARATE application for that.

Response action (tier C): block-sender requires --execute AND --confirm <sender>; otherwise it only prints the request.

Python 3 standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.

Examples:
  mimecast_api.py url-logs --since 24h --scan-result malicious
  mimecast_api.py attachment-logs --since 3d --result malicious
  mimecast_api.py impersonation-logs --since 7d
  mimecast_api.py message-search --from attacker@example.net --since 7d
  mimecast_api.py remediation-incidents --since 30d
  mimecast_api.py block-sender --sender attacker@example.net --to user@corp.example            # dry run
  mimecast_api.py block-sender --sender attacker@example.net --to user@corp.example --execute --confirm attacker@example.net
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE = "https://api.services.mimecast.com"
MAX_RETRIES = 5
_TOKEN = {"value": None, "exp": 0.0}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def base_url():
    return os.environ.get("MIMECAST_BASE_URL", DEFAULT_BASE).rstrip("/")


def token():
    if _TOKEN["value"] and time.time() < _TOKEN["exp"] - 60:
        return _TOKEN["value"]
    cid, sec = os.environ.get("MIMECAST_CLIENT_ID"), os.environ.get("MIMECAST_CLIENT_SECRET")
    if not cid or not sec:
        die("Set MIMECAST_CLIENT_ID and MIMECAST_CLIENT_SECRET", 2)
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid,
                                   "client_secret": sec}).encode()
    req = urllib.request.Request(base_url() + "/oauth/token", data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            res = json.loads(r.read())
    except urllib.error.HTTPError as e:
        die(f"Token request failed: HTTP {e.code} {e.read().decode(errors='replace')[:300]}", 3)
    except urllib.error.URLError as e:
        die(f"Token request network error: {e.reason}", 4)
    _TOKEN["value"] = res.get("access_token")
    _TOKEN["exp"] = time.time() + int(res.get("expires_in", 1800))
    if not _TOKEN["value"]:
        die("No access_token in token response", 3)
    return _TOKEN["value"]


def call(path, data_items, page_size=None, page_token=None, method="POST"):
    body = {"data": data_items}
    if page_size:
        body["meta"] = {"pagination": {"pageSize": page_size}}
        if page_token:
            body["meta"]["pagination"]["pageToken"] = page_token
    payload = json.dumps(body).encode()
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(base_url() + path, data=payload, method=method, headers={
            "Authorization": "Bearer " + token(), "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": "blue-team-skills/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                res = json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < MAX_RETRIES:
                hdr = e.headers.get("Retry-After") or e.headers.get("X-RateLimit-Reset") or ""
                try:
                    wait = float(hdr)
                    wait = wait / 1000.0 if wait > 1000 else wait  # API 1.0 documented ms
                except ValueError:
                    wait = 0
                wait = max(wait, min(60, 2 ** attempt))
                print(json.dumps({"warning": "HTTP 429", "retry_in_s": round(wait, 1)}), file=sys.stderr)
                time.sleep(wait)
                continue
            if e.code == 401 and attempt == 0:
                _TOKEN["value"] = None  # token expired: refresh once
                continue
            die(f"HTTP {e.code} on {path}: {e.read().decode(errors='replace')[:500]}", 3)
        except urllib.error.URLError as e:
            die(f"Network error on {path}: {e.reason}", 4)
        if res.get("fail"):
            die(f"API returned fail on {path}: {json.dumps(res['fail'])[:800]}", 3)
        return res
    die("Retries exhausted", 5)


def paged(path, data_items, list_key, page_size, limit):
    """Follow meta.pagination.next. list_key=None means rows are the items of data[]; otherwise data[0][list_key]."""
    rows, tok, pages = [], None, 0
    while True:
        res = call(path, data_items, page_size, tok)
        pages += 1
        data = res.get("data") or []
        if list_key:
            for d in data:
                rows.extend(d.get(list_key) or [])
        else:
            rows.extend(data)
        tok = ((res.get("meta") or {}).get("pagination") or {}).get("next")
        if not tok or (limit and len(rows) >= limit):
            break
    return {"items": rows[:limit] if limit else rows, "_meta": {"endpoint": path, "pages": pages}}


def mc_time(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S+0000")


def parse_since(s):
    now = dt.datetime.now(dt.timezone.utc)
    units = {"m": 60, "h": 3600, "d": 86400}
    if s and s[-1] in units and s[:-1].isdigit():
        return now - dt.timedelta(seconds=int(s[:-1]) * units[s[-1]])
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        die(f"Bad time value: {s}", 2)


def window(a):
    start = parse_since(a.since)
    end = parse_since(a.until) if a.until else dt.datetime.now(dt.timezone.utc)
    return mc_time(start), mc_time(end)


def cmd_ttp(a, path, list_key, extra):
    frm, to = window(a)
    item = {"from": frm, "to": to, "oldestFirst": False}
    item.update({k: v for k, v in extra.items() if v})
    return paged(path, [item], list_key, a.page_size, a.limit)


def cmd_message_search(a):
    frm, to = window(a)
    item = {"start": frm, "end": to, "searchReason": a.reason}
    adv = {k: v for k, v in {"from": a.sender, "to": a.recipient, "subject": a.subject,
                             "senderIP": a.sender_ip, "url": a.url}.items() if v}
    if adv:
        item["advancedTrackAndTraceOptions"] = adv
    if a.message_id:
        item["messageId"] = a.message_id
    if a.route:
        item["route"] = a.route
    if a.status:
        item["status"] = a.status
    if not adv and not a.message_id:
        die("Give at least one of --from/--to/--subject/--sender-ip/--url/--message-id", 2)
    return paged("/api/message-finder/search", [item], "trackedEmails", a.page_size, a.limit)


def cmd_incidents(a):
    frm, to = window(a)
    return paged("/api/ttp/remediation/find-incidents", [{"start": frm, "end": to}], None, a.page_size, a.limit)


def cmd_block_sender(a):
    item = {"sender": a.sender, "to": a.to, "action": "block"}
    plan = {"action": "email.block_sender", "tier": "C", "method": "POST",
            "path": "/api/managedsender/permit-or-block-sender", "body": {"data": [item]}}
    if not a.execute or a.confirm != a.sender:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Re-run with --execute --confirm <sender> after human approval."
        return plan
    res = call(plan["path"], [item])
    return {"executed": True, "request": plan, "response": res,
            "rollback": "Remove the managed sender entry in the console or re-run with action permit/remove (TODO-verify)"}


def main():
    ap = argparse.ArgumentParser(description="Mimecast API 2.0 client (read-only unless --execute)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_window(p, dflt="24h"):
        p.add_argument("--since", default=dflt, help="30m, 6h, 7d or ISO 8601")
        p.add_argument("--until", help="end time (default now)")
        p.add_argument("--page-size", type=int, default=100)
        p.add_argument("--limit", type=int, default=0, help="stop after N rows (0 = all)")

    u = sub.add_parser("url-logs", help="TTP URL Protection click logs")
    add_window(u)
    u.add_argument("--scan-result", choices=["all", "clean", "malicious"], default="all")
    u.add_argument("--route", choices=["all", "internal", "outbound", "inbound"], default="all")

    at = sub.add_parser("attachment-logs", help="TTP Attachment Protection logs")
    add_window(at)
    at.add_argument("--result", choices=["all", "malicious", "safe", "timeout"], default="all")
    at.add_argument("--route", choices=["all", "internal", "outbound", "inbound"], default="all")

    im = sub.add_parser("impersonation-logs", help="TTP Impersonation Protection logs")
    add_window(im)
    im.add_argument("--tagged-malicious", action="store_true")
    im.add_argument("--search-field", help="e.g. senderAddress, recipientAddress, subject (TODO-verify)")
    im.add_argument("--query")

    ms = sub.add_parser("message-search", help="Message Finder (track and trace), about 30 days")
    add_window(ms, "7d")
    ms.add_argument("--from", dest="sender")
    ms.add_argument("--to", dest="recipient")
    ms.add_argument("--subject")
    ms.add_argument("--sender-ip")
    ms.add_argument("--url")
    ms.add_argument("--message-id")
    ms.add_argument("--route", choices=["internal", "outbound", "inbound"])
    ms.add_argument("--status", choices=["accepted", "processing", "bulk_processing", "delivery", "bulk_delivery",
                                         "held", "bounced", "deferred", "rejected", "archived"])
    ms.add_argument("--reason", default="Security investigation", help="searchReason, recorded in Mimecast audit")

    ri = sub.add_parser("remediation-incidents", help="Threat remediation incidents")
    add_window(ri, "30d")

    bs = sub.add_parser("block-sender", help="TIER C: block a sender for a recipient (managed sender)")
    bs.add_argument("--sender", required=True)
    bs.add_argument("--to", required=True, help="recipient address the block applies to")
    bs.add_argument("--execute", action="store_true")
    bs.add_argument("--confirm", help="must equal --sender to execute")

    a = ap.parse_args()
    if a.cmd == "url-logs":
        res = cmd_ttp(a, "/api/ttp/url/get-logs", "clickLogs", {"scanResult": a.scan_result, "route": a.route})
    elif a.cmd == "attachment-logs":
        res = cmd_ttp(a, "/api/ttp/attachment/get-logs", "attachmentLogs", {"result": a.result, "route": a.route})
    elif a.cmd == "impersonation-logs":
        res = cmd_ttp(a, "/api/ttp/impersonation/get-logs", "impersonationLogs",
                      {"taggedMalicious": a.tagged_malicious, "searchField": a.search_field, "query": a.query})
    elif a.cmd == "message-search":
        res = cmd_message_search(a)
    elif a.cmd == "remediation-incidents":
        res = cmd_incidents(a)
    elif a.cmd == "block-sender":
        res = cmd_block_sender(a)
    else:
        die("unknown command", 2)
    json.dump(res, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
