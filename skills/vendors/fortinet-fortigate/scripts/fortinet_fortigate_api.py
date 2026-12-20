#!/usr/bin/env python3
"""fortinet_fortigate_api.py - small read-first CLI for FortiGate (FortiOS REST API) and FortiAnalyzer (JSON-RPC).

Status: NOT tested against a live FortiGate or FortiAnalyzer. Endpoints come from public Fortinet docs / KB
articles and the reviewed source of the community MCP servers (which cite FNDN paths), checked 2026-12.
See references/api.md for sources and the items still marked TODO-verify (log paging params, FAZ time zone).
Docs: https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/940602 (Using APIs),
      FortiOS / FortiAnalyzer API references on FNDN (https://fndn.fortinet.net, login required).

Environment:
  FORTIGATE_HOST                 host[:port] of the FortiGate management interface
  FORTIGATE_API_TOKEN            REST API admin token with a READ-ONLY admin profile
  FORTIGATE_VDOM                 VDOM name (default: root)
  FORTIGATE_RESPONSE_API_TOKEN   separate token (profile with firewall address read/write) for block-ip only
  FORTIGATE_VERIFY_SSL           "false" to skip TLS verification (lab only; default true)
  FORTIANALYZER_HOST             host[:port] of FortiAnalyzer
  FORTIANALYZER_API_TOKEN        FAZ 7.2.2+ API user token, JSON API access Read-Only
  FORTIANALYZER_ADOM             ADOM (default: root)
  FORTIANALYZER_VERIFY_SSL       "false" to skip TLS verification (lab only; default true)

Permissions per subcommand:
  status, policies, addresses, get, fgt-logs   FortiGate admin profile: read (System, Firewall, Log & Report)
  faz-logs, faz-alerts, faz-incidents          FortiAnalyzer API user: JSON API Read-Only, ADOM access
  block-ip (tier C)                            FORTIGATE_RESPONSE_API_TOKEN: Firewall address read/write

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
block-ip prints a dry run unless --execute and --confirm <ip> are both given.
Standard library only.
"""
import argparse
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
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def ssl_ctx(env_name):
    if os.environ.get(env_name, "true").lower() in ("0", "false", "no"):
        print(json.dumps({"warning": "TLS verification disabled by %s" % env_name}), file=sys.stderr)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def send(req, ctx):
    for attempt in range(MAX_RETRIES):
        try:
            with urllib.request.urlopen(req, timeout=90, context=ctx) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES - 1:
                wait = 2 ** attempt
                ra = e.headers.get("Retry-After")
                if ra and ra.isdigit():
                    wait = min(60, int(ra))
                print(json.dumps({"warning": "HTTP %s, backing off" % e.code, "seconds": wait}), file=sys.stderr)
                time.sleep(wait)
                continue
            if e.code == 404:
                return 404, None
            detail = e.read().decode("utf-8", "replace")[:2000]
            die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
    die("gave up after %d retries" % MAX_RETRIES)


def parse_since(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("time window must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    return {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]


# ---------------------------------------------------------------- FortiGate (FortiOS REST API)

class FortiGate:
    def __init__(self, token_env="FORTIGATE_API_TOKEN"):
        self.host = os.environ.get("FORTIGATE_HOST")
        self.token = os.environ.get(token_env)
        if not self.host or not self.token:
            die("FORTIGATE_HOST and %s must be set" % token_env)
        self.base = "https://%s/api/v2" % self.host.replace("https://", "").rstrip("/")
        self.vdom = os.environ.get("FORTIGATE_VDOM", "root")
        self.ctx = ssl_ctx("FORTIGATE_VERIFY_SSL")

    def call(self, method, path, params=None, body=None, allow_404=False):
        q = [("vdom", self.vdom)] + list((params or {}).items() if isinstance(params, dict) else (params or []))
        url = self.base + "/" + path.lstrip("/") + "?" + urllib.parse.urlencode(q, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json", "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        status, r = send(urllib.request.Request(url, data=data, method=method, headers=headers), self.ctx)
        if status == 404:
            if allow_404:
                return None
            die("HTTP 404 on %s" % path)
        return r


def cmd_status(a):
    return FortiGate().call("GET", "monitor/system/status")


def cmd_policies(a):
    path = "cmdb/firewall/policy" + ("/%s" % urllib.parse.quote(str(a.id), safe="") if a.id else "")
    r = FortiGate().call("GET", path)
    res = r.get("results") or []
    return {"count": len(res), "policies": res}


def cmd_addresses(a):
    fg = FortiGate()
    out = {"addresses": fg.call("GET", "cmdb/firewall/address").get("results") or []}
    if a.groups:
        out["groups"] = fg.call("GET", "cmdb/firewall/addrgrp").get("results") or []
    return out


def cmd_get(a):
    path = a.path.lstrip("/")
    if path.startswith("api/v2/"):
        path = path[len("api/v2/"):]
    if not re.match(r"^(cmdb|monitor|log)/", path):
        die("path must start with cmdb/, monitor/ or log/ (GET only)")
    params = []
    for kv in a.param or []:
        k, _, v = kv.partition("=")
        params.append((k, v))
    return FortiGate().call("GET", path, params)


def cmd_fgt_logs(a):
    fg = FortiGate()
    path = "log/%s/%s/%s" % (a.source, a.category, a.subtype) if a.subtype else "log/%s/%s" % (a.source, a.category)
    filters = list(a.filter or [])
    if a.last:
        since_ms = int((datetime.now(timezone.utc) - parse_since(a.last)).timestamp() * 1000)
        filters.append("_metadata.timestamp>=%d" % since_ms)
    out, start = [], 0
    while len(out) < a.max:
        rows = min(a.page, a.max - len(out))
        params = [("rows", rows), ("start", start)] + [("filter", f) for f in filters]  # rows/start: TODO-verify
        r = fg.call("GET", path, params)
        batch = r.get("results") or []
        out.extend(batch)
        start += len(batch)
        if len(batch) < rows:
            break
    return {"path": "/api/v2/" + path, "filters": filters, "count": len(out), "logs": out}


ADDR_PREFIX = "soc-block-"


def cmd_block_ip(a):
    try:
        ip = ipaddress.IPv4Address(a.ip)
    except ValueError:
        die("--ip must be a single IPv4 address (IPv6 uses firewall/address6, not implemented)")
    name = ADDR_PREFIX + str(ip)
    grp = urllib.parse.quote(a.group, safe="")
    action = "unblock" if a.unblock else "block"
    plan = {"action": action, "tier": "C", "capability": "fw.block_indicator", "ip": str(ip),
            "address_object": name, "group": a.group,
            "steps": (["PUT /api/v2/cmdb/firewall/addrgrp/%s (member list without %s)" % (a.group, name),
                       "DELETE /api/v2/cmdb/firewall/address/%s" % name] if a.unblock else
                      ["POST /api/v2/cmdb/firewall/address {name: %s, subnet: %s 255.255.255.255}" % (name, ip),
                       "PUT /api/v2/cmdb/firewall/addrgrp/%s (existing members + %s)" % (a.group, name)]),
            "precondition": "group %s must already be referenced by a deny policy" % a.group}
    if not a.execute or a.confirm != str(ip):
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % ip
        return plan

    fg = FortiGate(token_env="FORTIGATE_RESPONSE_API_TOKEN")
    g = fg.call("GET", "cmdb/firewall/addrgrp/" + grp)
    gres = (g.get("results") or [{}])[0]
    members = [m.get("name") for m in gres.get("member", []) if m.get("name")]
    if a.unblock:
        if name in members:
            fg.call("PUT", "cmdb/firewall/addrgrp/" + grp,
                    body={"member": [{"name": m} for m in members if m != name]})
        if fg.call("GET", "cmdb/firewall/address/" + urllib.parse.quote(name, safe=""), allow_404=True):
            fg.call("DELETE", "cmdb/firewall/address/" + urllib.parse.quote(name, safe=""))
    else:
        if not fg.call("GET", "cmdb/firewall/address/" + urllib.parse.quote(name, safe=""), allow_404=True):
            fg.call("POST", "cmdb/firewall/address",
                    body={"name": name, "subnet": "%s 255.255.255.255" % ip, "comment": (a.comment or "")[:255]})
        if name not in members:
            fg.call("PUT", "cmdb/firewall/addrgrp/" + grp, body={"member": [{"name": m} for m in members + [name]]})
    after = fg.call("GET", "cmdb/firewall/addrgrp/" + grp)
    now = [m.get("name") for m in ((after.get("results") or [{}])[0]).get("member", [])]
    ok = (name not in now) if a.unblock else (name in now)
    return {"executed": True, "request": plan, "verified": ok, "group_members_after": now,
            "rollback": None if a.unblock else "block-ip --ip %s --group %s --unblock --execute --confirm %s"
            % (ip, a.group, ip)}


# ---------------------------------------------------------------- FortiAnalyzer (JSON-RPC)

class FortiAnalyzer:
    def __init__(self, adom=None):
        self.host = os.environ.get("FORTIANALYZER_HOST")
        self.token = os.environ.get("FORTIANALYZER_API_TOKEN")
        if not self.host or not self.token:
            die("FORTIANALYZER_HOST and FORTIANALYZER_API_TOKEN must be set")
        self.url = "https://%s/jsonrpc" % self.host.replace("https://", "").rstrip("/")
        self.adom = adom or os.environ.get("FORTIANALYZER_ADOM", "root")
        self.ctx = ssl_ctx("FORTIANALYZER_VERIFY_SSL")
        self.req_id = 0

    def rpc(self, method, params):
        self.req_id += 1
        body = {"id": self.req_id, "jsonrpc": "2.0", "method": method, "params": [params]}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + self.token, "User-Agent": UA,
                                              "Content-Type": "application/json", "Accept": "application/json"})
        _, r = send(req, self.ctx)
        if r is None:
            die("HTTP 404 on /jsonrpc")
        if r.get("error"):
            die("JSON-RPC error: %s" % json.dumps(r["error"])[:1000])
        res = r.get("result")
        if isinstance(res, list):  # classic shape: [{"status": {...}, "data": ...}]
            item = res[0] if res else {}
            st = item.get("status") or {}
            if st.get("code", 0) != 0:
                die("FAZ status %s: %s" % (st.get("code"), st.get("message")))
            return item.get("data", item)
        return res if res is not None else {}

    @staticmethod
    def time_range(last):
        # FAZ expects "YYYY-MM-DD HH:MM:SS"; the time zone it interprets is TODO-verify (ADOM/device local time).
        end = datetime.now(timezone.utc)
        start = end - parse_since(last)
        fmt = "%Y-%m-%d %H:%M:%S"
        return {"start": start.strftime(fmt), "end": end.strftime(fmt)}


def rows_of(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("data", "alerts", "incidents"):
            if isinstance(data.get(k), list):
                return data[k]
    return []


def cmd_faz_logs(a):
    faz = FortiAnalyzer(a.adom)
    base = "/logview/adom/%s/logsearch" % faz.adom
    params = {"url": base, "apiver": 3, "logtype": a.logtype, "device": [{"devid": a.device}],
              "time-range": faz.time_range(a.last), "time-order": "desc", "limit": min(500, a.max), "offset": 0}
    if a.filter:
        params["filter"] = a.filter
    started = faz.rpc("add", params)
    tid = started.get("tid") if isinstance(started, dict) else None
    if tid is None:
        die("log search not started: %s" % json.dumps(started)[:500])
    path = "%s/%s" % (base, tid)
    out, offset, deadline = [], 0, time.time() + a.timeout
    try:
        while len(out) < a.max:
            page = min(500, a.max - len(out))
            r = faz.rpc("get", {"url": path, "apiver": 3, "limit": page, "offset": offset})
            pct = r.get("percentage", 100) if isinstance(r, dict) else 100
            if pct < 100:
                if time.time() > deadline:
                    die("log search timed out after %ss (narrow the filter or window)" % a.timeout)
                time.sleep(2)
                continue
            batch = rows_of(r)
            out.extend(batch)
            offset += len(batch)
            if len(batch) < page:
                break
    finally:
        try:
            faz.rpc("delete", {"url": path, "apiver": 3})
        except SystemExit:
            pass
    return {"adom": faz.adom, "logtype": a.logtype, "filter": a.filter, "window": a.last,
            "count": len(out), "logs": out}


def paged_get(faz, url, a, extra=None):
    out, offset = [], 0
    while len(out) < a.limit:
        page = min(500, a.limit - len(out))
        params = {"url": url, "apiver": 3, "time-range": faz.time_range(a.last), "limit": page, "offset": offset}
        if a.filter:
            params["filter"] = a.filter
        params.update(extra or {})
        batch = rows_of(faz.rpc("get", params))
        out.extend(batch)
        offset += len(batch)
        if len(batch) < page:
            break
    return out


def cmd_faz_alerts(a):
    faz = FortiAnalyzer(a.adom)
    res = paged_get(faz, "/eventmgmt/adom/%s/alerts" % faz.adom, a)
    return {"adom": faz.adom, "window": a.last, "count": len(res), "alerts": res}


def cmd_faz_incidents(a):
    faz = FortiAnalyzer(a.adom)
    res = paged_get(faz, "/incidentmgmt/adom/%s/incidents" % faz.adom, a)
    return {"adom": faz.adom, "window": a.last, "count": len(res), "incidents": res}


def main():
    p = argparse.ArgumentParser(description="FortiGate / FortiAnalyzer API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="FortiGate system status / version")
    s = sub.add_parser("policies", help="firewall policies (cmdb)")
    s.add_argument("--id", help="one policy id")
    s = sub.add_parser("addresses", help="address objects (and groups with --groups)")
    s.add_argument("--groups", action="store_true")
    s = sub.add_parser("get", help="raw GET on a cmdb/, monitor/ or log/ path")
    s.add_argument("path", help="e.g. monitor/vpn/ipsec or cmdb/firewall/local-in-policy")
    s.add_argument("--param", action="append", help="k=v query parameter (repeatable)")

    s = sub.add_parser("fgt-logs", help="FortiGate local logs /api/v2/log/<source>/<category>/<subtype>")
    s.add_argument("--source", default="memory", choices=["memory", "disk", "fortianalyzer", "forticloud"])
    s.add_argument("--category", default="event", help="event | traffic | utm (TODO-verify combinations)")
    s.add_argument("--subtype", default="system", help="e.g. system, vpn, user (event); forward (traffic); ips (utm)")
    s.add_argument("--filter", action="append", help="FortiOS log filter, repeatable (ANDed)")
    s.add_argument("--last", default=None, help="adds _metadata.timestamp filter, e.g. 24h")
    s.add_argument("--max", type=int, default=500)
    s.add_argument("--page", type=int, default=500)

    s = sub.add_parser("faz-logs", help="FortiAnalyzer log search (logview, apiver 3)")
    s.add_argument("--logtype", default="traffic", help="traffic, event, attack, virus, webfilter, app-ctrl, dns, ssl ...")
    s.add_argument("--filter", default=None, help='e.g. "dstip==203.0.113.7"')
    s.add_argument("--last", default="24h")
    s.add_argument("--device", default="All_FortiGate")
    s.add_argument("--adom", default=None)
    s.add_argument("--max", type=int, default=500)
    s.add_argument("--timeout", type=int, default=120)

    for name, fn in (("faz-alerts", "event handler alerts"), ("faz-incidents", "incidents")):
        s = sub.add_parser(name, help="FortiAnalyzer %s" % fn)
        s.add_argument("--last", default="24h")
        s.add_argument("--filter", default=None)
        s.add_argument("--adom", default=None)
        s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("block-ip", help="TIER C: add an IPv4 to a deny address group (dry run by default)")
    s.add_argument("--ip", required=True)
    s.add_argument("--group", required=True, help="existing address group used by a deny policy")
    s.add_argument("--comment", default=None, help="case ID and approver, stored on the address object")
    s.add_argument("--unblock", action="store_true", help="rollback: remove from group and delete the object")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal --ip")

    a = p.parse_args()
    handlers = {"status": cmd_status, "policies": cmd_policies, "addresses": cmd_addresses, "get": cmd_get,
                "fgt-logs": cmd_fgt_logs, "faz-logs": cmd_faz_logs, "faz-alerts": cmd_faz_alerts,
                "faz-incidents": cmd_faz_incidents, "block-ip": cmd_block_ip}
    print(json.dumps(handlers[a.cmd](a), indent=2, default=str))


if __name__ == "__main__":
    main()
