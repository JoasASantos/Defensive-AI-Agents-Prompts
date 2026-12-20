#!/usr/bin/env python3
"""check_point_api.py - small read-first CLI for the Check Point Management Web API.

Status: NOT tested against a live management server. Commands confirmed in the Management API reference
(https://sc1.checkpoint.com/documents/latest/APIs/index.html), the official Python SDK
(https://github.com/CheckPointSW/cp_mgmt_api_python_sdk) and the official MCP servers' source
(https://github.com/CheckPointSW/mcp-servers), checked 2026-12.

Environment:
  CHKP_MGMT_URL      e.g. https://mgmt.example.internal/web_api  (Smart-1 Cloud: the tenant "Web-API" URL)
  CHKP_API_KEY       API key of a dedicated administrator (read-only profile by default)
  CHKP_DOMAIN        optional, MDS domain
  CHKP_CA_BUNDLE     optional, CA file for a private/self-signed management certificate

Permissions:
  logs, rules, objects, where-used, gateways, protections   read-only profile (login uses "read-only": true)
  block-ip (tier C)    separate response administrator: edit the block group, Publish, Install Policy

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
block-ip prints a dry run unless --execute and --confirm <ip> are both given. Standard library only.
"""
import argparse
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class Mgmt:
    def __init__(self, read_only=True):
        self.base = (os.environ.get("CHKP_MGMT_URL") or "").rstrip("/")
        self.key = os.environ.get("CHKP_API_KEY")
        if not self.base or not self.key:
            die("CHKP_MGMT_URL and CHKP_API_KEY must be set")
        ca = os.environ.get("CHKP_CA_BUNDLE")
        self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.sid = None
        body = {"api-key": self.key, "read-only": read_only}
        if os.environ.get("CHKP_DOMAIN"):
            body["domain"] = os.environ["CHKP_DOMAIN"]
        r = self.call("login", body, auth=False)
        self.sid = r.get("sid")
        if not self.sid:
            die("login returned no sid")

    def call(self, command, body=None, auth=True):
        data = json.dumps(body or {}).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": UA}
        if auth:
            headers["X-chkp-sid"] = self.sid
        req = urllib.request.Request(self.base + "/" + command, data=data, method="POST", headers=headers)
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=120, context=self.ctx) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < MAX_RETRIES - 1:
                    wait = 2 ** attempt
                    ra = e.headers.get("Retry-After")
                    if ra and ra.isdigit():
                        wait = min(60, int(ra))
                    print(json.dumps({"warning": "HTTP %s, backing off" % e.code, "seconds": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                if command != "logout":
                    self.logout()
                die("HTTP %s on %s: %s" % (e.code, command, detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("gave up after %d retries" % MAX_RETRIES)

    def logout(self):
        if self.sid:
            sid, self.sid = self.sid, None
            try:
                req = urllib.request.Request(self.base + "/logout", data=b"{}", method="POST",
                                             headers={"Content-Type": "application/json", "X-chkp-sid": sid,
                                                      "User-Agent": UA})
                urllib.request.urlopen(req, timeout=30, context=self.ctx).read()
            except Exception:  # best effort
                pass

    def paged(self, command, body, key, limit):
        """limit/offset pagination over show-* list commands (response from/to/total)."""
        out, offset = [], 0
        while len(out) < limit:
            b = dict(body, limit=min(500, limit - len(out)), offset=offset)
            r = self.call(command, b)
            batch = r.get(key) or []
            out.extend(batch)
            offset += len(batch)
            if not batch or r.get("to", 0) >= r.get("total", 0):
                break
        return out

    def wait_task(self, task_id, timeout=600):
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = self.call("show-task", {"task-id": task_id, "details-level": "full"})
            tasks = r.get("tasks") or []
            status = tasks[0].get("status") if tasks else None
            if status and status != "in progress":
                return r
            time.sleep(3)
        return {"task-id": task_id, "status": "timeout"}


def cmd_logs(m, a):
    q = {"time-frame": a.time_frame, "max-logs-per-request": 100, "type": a.type}
    if a.filter:
        q["filter"] = a.filter
    if a.start or a.end:
        q["time-frame"] = "custom"
        if a.start:
            q["custom-start"] = a.start
        if a.end:
            q["custom-end"] = a.end
    r = m.call("show-logs", {"new-query": q})
    logs = list(r.get("logs") or [])
    qid = r.get("query-id")
    while qid and len(logs) < a.limit:
        r = m.call("show-logs", {"query-id": qid})
        batch = r.get("logs") or []
        if not batch:
            break
        logs.extend(batch)
        qid = r.get("query-id") or qid
    return {"filter": a.filter, "time_frame": q["time-frame"], "count": len(logs[: a.limit]), "logs": logs[: a.limit]}


def cmd_rules(m, a):
    body = {"name": a.layer, "details-level": "standard", "use-object-dictionary": True}
    if a.filter:
        body["filter"] = a.filter
    out, offset, objects = [], 0, {}
    while len(out) < a.limit:
        r = m.call("show-access-rulebase", dict(body, limit=min(500, a.limit - len(out)), offset=offset))
        batch = r.get("rulebase") or []
        for o in r.get("objects-dictionary") or []:
            objects[o.get("uid")] = {"name": o.get("name"), "type": o.get("type")}
        out.extend(batch)
        offset = r.get("to", offset)
        if not batch or r.get("to", 0) >= r.get("total", 0):
            break
    return {"layer": a.layer, "filter": a.filter, "rulebase": out, "objects": objects}


def cmd_objects(m, a):
    body = {"filter": a.filter, "details-level": "standard"}
    if a.type:
        body["type"] = a.type
    objs = m.paged("show-objects", body, "objects", a.limit)
    return {"filter": a.filter, "count": len(objs), "objects": objs}


def cmd_where_used(m, a):
    return m.call("where-used", {"name": a.name})


def cmd_gateways(m, a):
    gws = m.paged("show-gateways-and-servers", {"details-level": "standard"}, "objects", a.limit)
    return {"count": len(gws), "gateways": gws}


def cmd_protections(m, a):
    ps = m.paged("show-threat-protections", {"filter": a.filter}, "protections", a.limit)
    return {"filter": a.filter, "count": len(ps), "protections": ps}


def cmd_block_ip(a):
    try:
        ip = str(ipaddress.ip_address(a.ip))
    except ValueError:
        die("not an IP address: %s" % a.ip, 2)
    ipo = ipaddress.ip_address(ip)
    internal = ipo.is_loopback or ipo.is_link_local or ipo.is_unspecified or any(
        ipo in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
    if internal and not a.allow_private:
        die("refusing to block an internal IP without --allow-private", 2)
    name = "blk_" + ip
    steps = [
        {"command": "add-host", "body": {"name": name, "ip-address": ip, "comments": a.comment, "tags": ["ai-block"]}},
        {"command": "set-group", "body": {"name": a.group, "members": {"add": name}}},
        {"command": "publish", "body": {}},
    ]
    if a.install_package:
        body = {"policy-package": a.install_package, "access": True}
        if a.targets:
            body["targets"] = a.targets.split(",")
        steps.append({"command": "install-policy", "body": body})
    plan = {"action": "fw.block_indicator", "tier": "C", "ip": ip, "group": a.group, "steps": steps,
            "rollback": "set-group %s members.remove %s, publish, install-policy" % (a.group, name)}
    if not a.execute or a.confirm != ip:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % ip
        return plan
    m = Mgmt(read_only=False)
    results = []
    try:
        for s in steps:
            r = m.call(s["command"], s["body"])
            if s["command"] in ("publish", "install-policy") and r.get("task-id"):
                r = m.wait_task(r["task-id"])
            results.append({"command": s["command"], "response": r})
    finally:
        m.logout()
    return {"executed": True, "plan": plan, "results": results,
            "verify": "where-used %s; show-logs filter 'dst:%s' after install" % (a.group, ip)}


def main():
    p = argparse.ArgumentParser(description="Check Point Management API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("logs", help="show-logs with query-id paging")
    s.add_argument("--filter", default="", help="e.g. \"src:10.1.2.3 AND action:Drop\"")
    s.add_argument("--time-frame", default="last-24-hours",
                   choices=["last-hour", "today", "last-24-hours", "yesterday", "this-week", "this-month",
                            "last-7-days", "last-30-days", "all-time", "custom"])
    s.add_argument("--start", help="ISO 8601 (sets time-frame custom)")
    s.add_argument("--end", help="ISO 8601")
    s.add_argument("--type", default="logs", choices=["logs", "audit"])
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("rules", help="show-access-rulebase for a layer")
    s.add_argument("--layer", required=True, help="access layer name, e.g. Network")
    s.add_argument("--filter", default=None, help="text or IP to match")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("objects", help="show-objects by text filter")
    s.add_argument("filter")
    s.add_argument("--type", default=None, help="host | network | group | address-range | ...")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("where-used", help="where an object is used")
    s.add_argument("name")

    s = sub.add_parser("gateways", help="show-gateways-and-servers")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("protections", help="show-threat-protections (e.g. by CVE)")
    s.add_argument("filter")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("block-ip", help="TIER C: add IP to block group + publish (dry run unless --execute --confirm <ip>)")
    s.add_argument("ip")
    s.add_argument("--group", default="AI_Blocklist", help="group referenced by an existing Drop rule")
    s.add_argument("--comment", required=True, help="case ID / justification")
    s.add_argument("--install-package", default=None, help="policy package to install after publish")
    s.add_argument("--targets", default=None, help="comma-separated gateway names for install-policy")
    s.add_argument("--allow-private", action="store_true")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the IP")

    a = p.parse_args()
    if a.cmd == "block-ip":
        print(json.dumps(cmd_block_ip(a), indent=2, default=str))
        return
    handlers = {"logs": cmd_logs, "rules": cmd_rules, "objects": cmd_objects, "where-used": cmd_where_used,
                "gateways": cmd_gateways, "protections": cmd_protections}
    m = Mgmt(read_only=True)
    try:
        result = handlers[a.cmd](m, a)
    finally:
        m.logout()
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
