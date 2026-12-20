#!/usr/bin/env python3
"""extrahop_api.py - small read-first CLI for the ExtraHop RevealX REST API (RevealX 360 or Enterprise).

Status: NOT tested against a live console. Endpoints confirmed in ExtraHop's official endpoint references and
code samples (https://github.com/ExtraHop/agent-skills, https://github.com/ExtraHop/code-examples) and the REST
API guides (https://docs.extrahop.com/current/rx360-rest-api/), checked 2026-12. See references/api.md.

Environment:
  EXTRAHOP_HOST                                   console API hostname (no scheme)
  EXTRAHOP_CLIENT_ID, EXTRAHOP_CLIENT_SECRET      RevealX 360 REST API credentials (read-only by default), or
  EXTRAHOP_API_KEY                                RevealX Enterprise API key
  EXTRAHOP_INSECURE                               "true" skips TLS verification (labs only)

Privileges per subcommand:
  detections, detection, devices, device, records, eql, investigations   NDR module + Full read-only
  pcap                                                                    + Packets access (sensitive output)
  update-detection, watchlist-add (R*, gated)                             Full write -- separate credentials

Output: JSON on stdout (pcap writes a file and prints metadata), errors on stderr, non-zero exit on failure.
Write actions print a dry run unless --execute and --confirm <id> are both given.
Standard library only.
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def rel_ms(value):
    """'24h' / '30m' / '7d' -> negative relative ms; digits pass through as int."""
    if value is None:
        return None
    if re.fullmatch(r"-?\d+", str(value)):
        return int(value)
    m = re.fullmatch(r"(\d+)([smhd])", str(value))
    if not m:
        die("time must look like 30m, 24h, 7d or epoch ms")
    mult = {"s": 1000, "m": 60000, "h": 3600000, "d": 86400000}[m.group(2)]
    return -int(m.group(1)) * mult


class ExtraHop:
    def __init__(self):
        host = (os.environ.get("EXTRAHOP_HOST") or "").strip()
        if not host:
            die("EXTRAHOP_HOST must be set")
        host = re.sub(r"^https?://", "", host).rstrip("/")
        self.host = host
        self.api_key = os.environ.get("EXTRAHOP_API_KEY")
        self.cid = os.environ.get("EXTRAHOP_CLIENT_ID")
        self.secret = os.environ.get("EXTRAHOP_CLIENT_SECRET")
        if not self.api_key and not (self.cid and self.secret):
            die("set EXTRAHOP_CLIENT_ID + EXTRAHOP_CLIENT_SECRET (RevealX 360) or EXTRAHOP_API_KEY (Enterprise)")
        self.ctx = ssl._create_unverified_context() if os.environ.get("EXTRAHOP_INSECURE", "").lower() == "true" else None
        self.token = None
        self.token_exp = 0

    def _auth_header(self):
        if self.api_key:
            return "ExtraHop apikey=" + self.api_key
        if not self.token or time.time() > self.token_exp - 60:
            basic = base64.b64encode(("%s:%s" % (self.cid, self.secret)).encode()).decode()
            req = urllib.request.Request("https://%s/oauth2/token" % self.host, data=b"grant_type=client_credentials",
                                         method="POST", headers={"Authorization": "Basic " + basic,
                                                                 "Content-Type": "application/x-www-form-urlencoded",
                                                                 "Accept": "application/json", "User-Agent": UA})
            body = json.loads(self._send(req) or b"{}")
            self.token = body.get("access_token")
            if not self.token:
                die("token request returned no access_token")
            self.token_exp = time.time() + int(body.get("expires_in", 3600))
        return "Bearer " + self.token

    def _send(self, req):
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=300, context=self.ctx) as resp:
                    return resp.read()
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    ra = e.headers.get("Retry-After")
                    wait = int(ra) if ra and ra.isdigit() else 10 + 5 * attempt  # record queries: ~1 per 10 s
                    print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                    time.sleep(min(wait, 60))
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("gave up after %d retries" % MAX_RETRIES)

    def raw(self, method, path, params=None, body=None, accept="application/json"):
        url = "https://%s/api/v1%s" % (self.host, path)
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": self._auth_header(), "Accept": accept, "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        return self._send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def call(self, method, path, params=None, body=None):
        raw = self.raw(method, path, params, body)
        return json.loads(raw) if raw else {}


def paged_search(eh, path, body, limit, page=1000):
    out, offset = [], 0
    while len(out) < limit:
        b = dict(body, limit=min(page, limit - len(out)), offset=offset)
        r = eh.call("POST", path, body=b)
        batch = r if isinstance(r, list) else (r.get("results") or r.get("devices") or [])
        out.extend(batch)
        offset += len(batch)
        if len(batch) < b["limit"]:
            break
    return out


def cmd_detections(eh, a):
    flt = {}
    if a.status:
        flt["status"] = a.status.split(",")
    if a.min_risk:
        flt["risk_score_min"] = a.min_risk
    if a.types:
        flt["types"] = a.types.split(",")
    if a.categories:
        flt["categories"] = a.categories.split(",")
    body = {"from": rel_ms(a.since), "until": 0, "sort": [{"field": "mod_time", "direction": "desc"}]}
    if flt:
        body["filter"] = flt
    dets = paged_search(eh, "/detections/search", body, a.limit)
    return {"request": body, "count": len(dets), "detections": dets}


def cmd_detection(eh, a):
    det = eh.call("GET", "/detections/%d" % a.id, {"include_activity_log": "true"})
    out = {"detection": det}
    if a.related:
        out["related"] = eh.call("GET", "/detections/%d/related" % a.id)
    return out


def device_filter(value):
    try:
        ipaddress.ip_address(value)
        return {"field": "ipaddr", "operator": "=", "operand": value}
    except ValueError:
        pass
    if re.fullmatch(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", value):
        return {"field": "macaddr", "operator": "=", "operand": value}
    return {"field": "name", "operator": "~", "operand": value}  # "~" (contains/regex) TODO-verify in API explorer


def cmd_devices(eh, a):
    body = {"active_from": rel_ms(a.active_since), "active_until": 0}
    if a.match:
        body["filter"] = device_filter(a.match)
    devs = paged_search(eh, "/devices/search", body, a.limit)
    return {"request": body, "count": len(devs), "devices": devs}


def cmd_device(eh, a):
    if a.id.isdigit():
        dev_id = int(a.id)
    else:
        found = paged_search(eh, "/devices/search", {"filter": device_filter(a.id), "active_from": rel_ms("30d")}, 10)
        if not found:
            die("no device found for %s" % a.id, 2)
        if len(found) > 1:
            return {"note": "several devices matched; pick an id", "devices": found}
        dev_id = found[0]["id"]
    out = {"device": eh.call("GET", "/devices/%d" % dev_id)}
    for sub in ("ipaddrs", "dnsnames", "tags", "devicegroups"):
        out[sub] = eh.call("GET", "/devices/%d/%s" % (dev_id, sub))
    return out


def records_loop(eh, first_path, body, limit, ttl):
    r = eh.call("POST", first_path, body=body)
    recs = list(r.get("records") or [])
    cursor = r.get("cursor")
    while cursor and len(recs) < limit:
        nxt = eh.call("POST", "/records/cursor", {"context_ttl": ttl}, {"cursor": cursor})
        batch = nxt.get("records") or []
        if not batch:
            break
        recs.extend(batch)
        cursor = nxt.get("cursor")
    out = {"request": body, "total": r.get("total"), "count": min(len(recs), limit), "records": recs[:limit]}
    if "summary" in r:
        out["summary"] = r["summary"]
        out["truncated"] = len(r["summary"]) >= body.get("limit", 0)
    return out


def cmd_records(eh, a):
    body = {"from": rel_ms(a.since), "until": 0, "limit": min(a.limit, 10000), "context_ttl": a.ttl}
    if a.types:
        body["types"] = a.types.split(",")
    if a.filter:
        try:
            body["filter"] = json.loads(a.filter)
        except ValueError:
            die("--filter must be JSON, e.g. '{\"field\":\"clientAddr\",\"operator\":\"=\",\"operand\":\"10.1.2.3\"}'")
    if a.group_by:
        body["aggregations"] = {"fields": a.group_by.split(",")}
    return records_loop(eh, "/records/search", body, a.limit, a.ttl)


def cmd_eql(eh, a):
    body = {"eql": a.query, "from": rel_ms(a.since), "until": 0, "limit": min(a.limit, 10000), "context_ttl": a.ttl}
    return records_loop(eh, "/search/eql/records", body, a.limit, a.ttl)


def cmd_investigations(eh, a):
    body = {}
    r = eh.call("POST", "/investigations/search", body=body)
    items = r if isinstance(r, list) else r.get("results") or r
    return {"investigations": items}


def cmd_pcap(eh, a):
    params = {"from": a.since if str(a.since).startswith("-") else "-" + a.since, "until": a.until,
              "ip1": a.ip1, "port1": a.port1, "ip2": a.ip2, "port2": a.port2, "bpf": a.bpf,
              "output": "pcap", "limit_bytes": a.limit_bytes, "always_return_body": "true"}
    if not (a.ip1 or a.bpf):
        die("give at least --ip1 or --bpf (unscoped packet searches are expensive and sensitive)")
    data = eh.raw("GET", "/packets/search", params, accept="application/octet-stream")
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data or b"")
    return {"file": os.path.abspath(a.out), "bytes": len(data or b""), "params": params,
            "note": "Packets may contain credentials and files: handle as sensitive evidence."}


def cmd_update_detection(eh, a):
    body = {k: v for k, v in (("status", a.status), ("resolution", a.resolution), ("assignee", a.assignee),
                              ("ticket_id", a.ticket_id)) if v is not None}
    plan = {"action": "update detection", "tier": "R*", "method": "PATCH", "endpoint": "/detections/%d" % a.id,
            "body": body}
    if not a.execute or a.confirm != str(a.id):
        plan.update({"dry_run": True, "note": "Not executed. Then --execute --confirm %d" % a.id})
        return plan
    eh.call("PATCH", "/detections/%d" % a.id, body=body)
    return {"executed": True, "request": plan, "verify": "detection %d" % a.id}


def cmd_watchlist_add(eh, a):
    plan = {"action": "add device to watchlist", "tier": "R*", "method": "POST",
            "endpoint": "/watchlist/device/%d" % a.id}
    if not a.execute or a.confirm != str(a.id):
        plan.update({"dry_run": True, "note": "Not executed. Then --execute --confirm %d" % a.id})
        return plan
    eh.call("POST", "/watchlist/device/%d" % a.id)
    return {"executed": True, "request": plan, "rollback": "DELETE /watchlist/device/%d" % a.id}


def main():
    p = argparse.ArgumentParser(description="ExtraHop RevealX API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("detections", help="search detections")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=200)
    s.add_argument("--status", help="comma list: .none,new,in_progress,acknowledged,closed")
    s.add_argument("--min-risk", type=int, default=0)
    s.add_argument("--types", help="comma list of detection type keys")
    s.add_argument("--categories", help="comma list")

    s = sub.add_parser("detection", help="one detection with activity log")
    s.add_argument("id", type=int)
    s.add_argument("--related", action="store_true")

    s = sub.add_parser("devices", help="search active devices by IP, MAC or name")
    s.add_argument("--match", help="IP, MAC or name fragment")
    s.add_argument("--active-since", default="7d")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("device", help="device details by API id, IP, MAC or name")
    s.add_argument("id")

    for name, hlp in (("records", "record search (needs recordstore / Premium Investigation)"),
                      ("eql", "EQL record search")):
        s = sub.add_parser(name, help=hlp)
        if name == "eql":
            s.add_argument("query", help='e.g. userAgent ~ "python-requests"')
        else:
            s.add_argument("--types", help="comma list, e.g. ~flow,~http,~ssl_open,~dns_request")
            s.add_argument("--filter", help="JSON filter {field, operator, operand} or {operator, rules}")
            s.add_argument("--group-by", help="comma list of fields to aggregate on")
        s.add_argument("--since", default="1h")
        s.add_argument("--limit", type=int, default=500)
        s.add_argument("--ttl", type=int, default=300000, help="cursor context_ttl in ms")

    sub.add_parser("investigations", help="list investigations")

    s = sub.add_parser("pcap", help="download packets to a file (sensitive)")
    s.add_argument("--since", default="10m")
    s.add_argument("--until", default="0")
    s.add_argument("--ip1")
    s.add_argument("--port1")
    s.add_argument("--ip2")
    s.add_argument("--port2")
    s.add_argument("--bpf")
    s.add_argument("--limit-bytes", default="50MB")
    s.add_argument("--out", required=True)

    s = sub.add_parser("update-detection", help="R*: set status/resolution/assignee (dry run by default)")
    s.add_argument("id", type=int)
    s.add_argument("--status", choices=["new", "in_progress", "acknowledged", "closed"])
    s.add_argument("--resolution", choices=["action_taken", "no_action_taken"])
    s.add_argument("--assignee")
    s.add_argument("--ticket-id")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the detection id")

    s = sub.add_parser("watchlist-add", help="R*: add a device to the watchlist (dry run by default)")
    s.add_argument("id", type=int)
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the device id")

    a = p.parse_args()
    handlers = {"detections": cmd_detections, "detection": cmd_detection, "devices": cmd_devices,
                "device": cmd_device, "records": cmd_records, "eql": cmd_eql,
                "investigations": cmd_investigations, "pcap": cmd_pcap,
                "update-detection": cmd_update_detection, "watchlist-add": cmd_watchlist_add}
    dry_only = a.cmd in ("update-detection", "watchlist-add") and not a.execute
    eh = None if dry_only else ExtraHop()
    print(json.dumps(handlers[a.cmd](eh, a), indent=2, default=str))


if __name__ == "__main__":
    main()
