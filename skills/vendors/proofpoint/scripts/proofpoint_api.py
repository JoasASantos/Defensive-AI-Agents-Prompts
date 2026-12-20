#!/usr/bin/env python3
"""proofpoint_api.py: read-only CLI for the Proofpoint TAP v2 API (blue-team agents).

Status: NOT tested against a live tenant. Written from the official TAP API documentation:
  https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation (checked 2026-12)

Auth: HTTP Basic with a TAP service credential (TAP Dashboard > Settings > Connected Applications).
  PROOFPOINT_SERVICE_PRINCIPAL, PROOFPOINT_SERVICE_SECRET   (required)
  PROOFPOINT_BASE_URL                                       (optional, default https://tap-api-v2.proofpoint.com)
TAP credentials are read-only; this script has no response actions (TAP exposes none).

Python 3 standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.

Examples:
  proofpoint_api.py siem --kind clicks-permitted --since 6h
  proofpoint_api.py siem --kind all --since 2d --threat-status active --threat-status falsePositive
  proofpoint_api.py forensics --threat-id <threatId>
  proofpoint_api.py campaign <campaignId>
  proofpoint_api.py campaign-ids --since 24h
  proofpoint_api.py threat <threatId>
  proofpoint_api.py vap --window 30
  proofpoint_api.py top-clickers --window 30
  proofpoint_api.py decode-url "https://urldefense.com/v3/__..."
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE = "https://tap-api-v2.proofpoint.com"
SIEM_KINDS = {
    "all": "/v2/siem/all",
    "issues": "/v2/siem/issues",
    "messages-delivered": "/v2/siem/messages/delivered",
    "messages-blocked": "/v2/siem/messages/blocked",
    "clicks-permitted": "/v2/siem/clicks/permitted",
    "clicks-blocked": "/v2/siem/clicks/blocked",
}
SIEM_ARRAYS = ("messagesDelivered", "messagesBlocked", "clicksPermitted", "clicksBlocked")
MAX_RETRIES = 4


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def creds():
    p = os.environ.get("PROOFPOINT_SERVICE_PRINCIPAL")
    s = os.environ.get("PROOFPOINT_SERVICE_SECRET")
    if not p or not s:
        die("Set PROOFPOINT_SERVICE_PRINCIPAL and PROOFPOINT_SERVICE_SECRET", 2)
    return "Basic " + base64.b64encode(f"{p}:{s}".encode()).decode()


def base_url():
    return os.environ.get("PROOFPOINT_BASE_URL", DEFAULT_BASE).rstrip("/")


def request(method, path, params=None, body=None, auth=True):
    url = base_url() + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Accept": "application/json", "User-Agent": "blue-team-skills/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if auth:
        headers["Authorization"] = creds()
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                if not raw:
                    return {}
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            if e.code == 429:
                # TAP throttles on a rolling 24 h window; a long wait will not help much. Back off briefly, then stop.
                wait = int(e.headers.get("Retry-After", "0") or 0) or min(60, 5 * 2 ** attempt)
                if attempt < MAX_RETRIES:
                    print(json.dumps({"warning": "HTTP 429 (TAP 24h throttle)", "retry_in_s": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
            detail = e.read().decode(errors="replace")[:500]
            die(f"HTTP {e.code} on {method} {path}: {detail}", 3)
        except urllib.error.URLError as e:
            die(f"Network error on {path}: {e.reason}", 4)
    die("Retries exhausted", 5)


def parse_since(s):
    """'90m', '6h', '2d' or ISO 8601 -> aware UTC datetime."""
    now = dt.datetime.now(dt.timezone.utc)
    units = {"m": 60, "h": 3600, "d": 86400}
    if s and s[-1] in units and s[:-1].isdigit():
        return now - dt.timedelta(seconds=int(s[:-1]) * units[s[-1]])
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        die(f"Bad --since value: {s} (use 30m, 6h, 2d or ISO 8601)", 2)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_siem(a):
    start = parse_since(a.since)
    end = dt.datetime.now(dt.timezone.utc)
    if end - start > dt.timedelta(days=7):
        print(json.dumps({"warning": "TAP SIEM lookback is 7 days; clamping"}), file=sys.stderr)
        start = end - dt.timedelta(days=7) + dt.timedelta(minutes=5)
    out = {k: [] for k in SIEM_ARRAYS}
    windows = 0
    cur = start
    while cur < end:  # no paging in the SIEM API: walk the range in <= 1 h intervals
        nxt = min(cur + dt.timedelta(hours=1), end)
        if (nxt - cur).total_seconds() < 30:
            break
        params = {"format": "JSON", "interval": f"{iso(cur)}/{iso(nxt)}"}
        if a.threat_type:
            params["threatType"] = a.threat_type
        if a.threat_status:
            params["threatStatus"] = a.threat_status
        res = request("GET", SIEM_KINDS[a.kind], params)
        for k in SIEM_ARRAYS:
            out[k].extend(res.get(k) or [])
        windows += 1
        if a.limit and sum(len(v) for v in out.values()) >= a.limit:
            break
        cur = nxt
    out["_meta"] = {"endpoint": SIEM_KINDS[a.kind], "from": iso(start), "to": iso(end),
                    "api_calls": windows, "counts": {k: len(out[k]) for k in SIEM_ARRAYS}}
    return out


def cmd_forensics(a):
    if bool(a.threat_id) == bool(a.campaign_id):
        die("Give exactly one of --threat-id or --campaign-id", 2)
    params = {"threatId": a.threat_id} if a.threat_id else {"campaignId": a.campaign_id}
    if a.threat_id and a.include_campaign:
        params["includeCampaignForensics"] = "true"
    return request("GET", "/v2/forensics", params)


def paged(path, params, list_key, size, limit):
    items, page = [], 1
    while True:
        res = request("GET", path, dict(params, size=size, page=page))
        batch = res.get(list_key) or []
        items.extend(batch)
        if len(batch) < size or (limit and len(items) >= limit):
            break
        page += 1
    return {list_key: items[:limit] if limit else items, "_meta": {"pages": page}}


def cmd_campaign_ids(a):
    end = dt.datetime.now(dt.timezone.utc)
    start = max(parse_since(a.since), end - dt.timedelta(days=1))  # interval max 1 day
    return paged("/v2/campaign/ids", {"interval": f"{iso(start)}/{iso(end)}"}, "campaigns", a.size, a.limit)


def cmd_people(a, path, list_key):
    return paged(path, {"window": a.window}, list_key, a.size, a.limit)


def main():
    ap = argparse.ArgumentParser(description="Read-only Proofpoint TAP v2 API client")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("siem", help="SIEM API events (messages/clicks), walks 1 h windows, 7 d max")
    s.add_argument("--kind", choices=sorted(SIEM_KINDS), default="all")
    s.add_argument("--since", default="1h", help="30m, 6h, 2d or ISO 8601 (default 1h)")
    s.add_argument("--threat-type", choices=["url", "attachment", "messageText"])
    s.add_argument("--threat-status", action="append", choices=["active", "cleared", "falsePositive"])
    s.add_argument("--limit", type=int, default=0, help="stop after N events (0 = no limit)")

    f = sub.add_parser("forensics", help="Forensics for a threat or campaign")
    f.add_argument("--threat-id")
    f.add_argument("--campaign-id")
    f.add_argument("--include-campaign", action="store_true", help="includeCampaignForensics=true (threat only)")

    c = sub.add_parser("campaign", help="Campaign details")
    c.add_argument("campaign_id")

    ci = sub.add_parser("campaign-ids", help="Campaign IDs in a window (max 1 day)")
    ci.add_argument("--since", default="24h")
    ci.add_argument("--size", type=int, default=100)
    ci.add_argument("--limit", type=int, default=0)

    t = sub.add_parser("threat", help="Threat summary by threat ID")
    t.add_argument("threat_id")

    for name, hlp, dflt in (("vap", "Very Attacked People", 1000), ("top-clickers", "Top clickers", 100)):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("--window", type=int, choices=[14, 30, 90], default=30)
        p.add_argument("--size", type=int, default=dflt)
        p.add_argument("--limit", type=int, default=0)

    d = sub.add_parser("decode-url", help="Decode URL Defense rewritten URLs")
    d.add_argument("urls", nargs="+")
    d.add_argument("--no-auth", action="store_true", help="call without credentials (fewer fields returned)")

    a = ap.parse_args()
    if a.cmd == "siem":
        res = cmd_siem(a)
    elif a.cmd == "forensics":
        res = cmd_forensics(a)
    elif a.cmd == "campaign":
        res = request("GET", "/v2/campaign/" + urllib.parse.quote(a.campaign_id, safe=""))
    elif a.cmd == "campaign-ids":
        res = cmd_campaign_ids(a)
    elif a.cmd == "threat":
        res = request("GET", "/v2/threat/summary/" + urllib.parse.quote(a.threat_id, safe=""))
    elif a.cmd == "vap":
        res = cmd_people(a, "/v2/people/vap", "users")
    elif a.cmd == "top-clickers":
        res = cmd_people(a, "/v2/people/top-clickers", "users")
    elif a.cmd == "decode-url":
        res = request("POST", "/v2/url/decode", body={"urls": a.urls}, auth=not a.no_auth)
    else:
        die("unknown command", 2)
    json.dump(res, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
