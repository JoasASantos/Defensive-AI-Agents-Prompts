#!/usr/bin/env python3
"""Kaspersky API helper for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant or server. Paths come from official docs (checked 2026-12):
  KUMA REST API v1 ........ https://support.kaspersky.com/KUMA/3.2/en-US/217973.htm (+ 222254, 222255, 222256, 222297)
  KSC Open API ............ https://support.kaspersky.com/help/KSC/15.2/KSCAPI/index.html
  Threat Intelligence Portal https://tip.kaspersky.com/Help/api/apis/tip-threat-lookup-api
  OpenTIP ................. https://github.com/KasperskyLab/threat-intelligence/tree/master/opentip-mcp (opentip.py)
  KATA/KEDR (7.1) ......... https://support.kaspersky.com/KATA/7.1/en-US/227251.htm (sensors), 181506 (detects),
                            227597 (settings), 227448 / 227577 (enable / disable network isolation)

Environment variables (only those for the product you call):
  KUMA_URL (e.g. https://kuma.example.com:7223), KUMA_TOKEN, KUMA_CA_FILE (optional CA bundle)
  KSC_URL (e.g. https://ksc.example.com:13299), KSC_USERNAME, KSC_PASSWORD, KSC_INTERNAL=1|0 (default 1),
    KSC_CA_FILE (optional), KSC_VERIFY_SSL=false (discouraged; lab only)
  KTIP_TOKEN  (Threat Intelligence Portal bearer token)
  OPENTIP_API_KEY (OpenTIP, header x-api-key)
  KATA_URL (e.g. https://kata-cn.example.com:443), KATA_EXTERNAL_ID (external-system UUID registered in KATA),
    KATA_CERT + KATA_KEY (TLS client certificate and key of that external system), KATA_CA_FILE (optional),
    KATA_VERIFY_SSL=false (discouraged; lab only)
Required permissions: KUMA token user with read rights on alerts/events/assets (closing alerts needs analyst rights);
KSC account with read access to the administration group(s) (running tasks needs task-execute rights).

Read-only by default: state-changing commands (kuma-close-alert, ksc-run-task, kata-isolate, kata-release) only print the planned request
unless both --execute and --confirm "<target>" are given.
Output: JSON on stdout, errors on stderr, non-zero exit on failure.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/kaspersky-cli"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def env(name, required=True, default=None):
    v = os.environ.get(name, default)
    if required and not v:
        die(f"set {name}")
    return v


def rfc3339(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def since_epoch(s):
    units = {"m": 60, "h": 3600, "d": 86400}
    if s and s[-1] in units and s[:-1].isdigit():
        return int(time.time()) - int(s[:-1]) * units[s[-1]]
    die(f"cannot parse '{s}' (use 30m, 24h, 7d)")


def ssl_ctx(prefix):
    ca = os.environ.get(f"{prefix}_CA_FILE")
    if os.environ.get(f"{prefix}_VERIFY_SSL", "true").lower() == "false":
        print(f"WARNING: TLS verification disabled for {prefix}", file=sys.stderr)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def http(method, url, headers=None, body=None, ctx=None, retries=5, raw_body=None):
    headers = dict(headers or {})
    headers["User-Agent"] = UA
    data = raw_body
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=180, context=ctx) as r:
                txt = r.read().decode(errors="replace")
                return json.loads(txt) if txt.strip() else {"status": r.status}
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries - 1:
                wait = int(e.headers.get("Retry-After", 0) or 0) or 2 ** (attempt + 1)
                print(f"429 rate limited, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            detail = e.read().decode(errors="replace")[:2000]
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error {url.split('?')[0]}: {e.reason}")
    die("retries exhausted")


def gate(args, target, plan):
    if not args.execute or args.confirm != target:
        out({"dry_run": True, "would_do": plan,
             "hint": f'add --execute --confirm "{target}" after human approval'})
        sys.exit(0)


# ---------------- KUMA ----------------
def kuma(method, path, params=None, body=None):
    base = env("KUMA_URL").rstrip("/")
    url = base + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    return http(method, url, {"Authorization": f"Bearer {env('KUMA_TOKEN')}", "Accept": "application/json"},
                body, ssl_ctx("KUMA"))


def kuma_paged(path, params, limit, page_size=250):
    items, page = [], 1
    while len(items) < limit:
        q = list(params) + [("page", page)]
        batch = kuma("GET", path, q) or []
        if not isinstance(batch, list):
            die(f"unexpected response: {str(batch)[:300]}")
        items.extend(batch)
        if len(batch) < page_size:
            break
        page += 1
    return items[:limit]


# ---------------- KSC ----------------
class KSC:
    def __init__(self):
        self.base = env("KSC_URL").rstrip("/")
        self.ctx = ssl_ctx("KSC")
        self.session = None

    def start(self):
        u = base64.b64encode(env("KSC_USERNAME").encode()).decode()
        p = base64.b64encode(env("KSC_PASSWORD").encode()).decode()
        internal = os.environ.get("KSC_INTERNAL", "1")
        auth = f'KSCBasic user="{u}", pass="{p}", internal="{internal}"'
        r = http("POST", f"{self.base}/api/v1.0/Session.StartSession", {"Authorization": auth}, {}, self.ctx)
        self.session = r.get("PxgRetVal") or die("KSC login failed (no session id)")

    def call(self, method, params=None):
        if not self.session:
            self.start()
        r = http("POST", f"{self.base}/api/v1.0/{method}", {"X-KSC-Session": self.session}, params or {}, self.ctx)
        if isinstance(r, dict) and r.get("PxgError"):
            die(f"KSC {method} error: {r['PxgError']}")
        return r

    def end(self):
        if self.session:
            try:
                http("POST", f"{self.base}/api/v1.0/Session.EndSession", {"X-KSC-Session": self.session}, {},
                     self.ctx, retries=1)
            except SystemExit:
                pass

    def chunks(self, accessor, limit, step=100):
        total = self.call("ChunkAccessor.GetItemsCount", {"strAccessor": accessor}).get("PxgRetVal", 0)
        items, start = [], 0
        while start < min(total, limit):
            r = self.call("ChunkAccessor.GetItemsChunk",
                          {"strAccessor": accessor, "nStart": start, "nCount": min(step, limit - start)})
            items.extend((r.get("pChunk") or {}).get("KLCSP_ITERATOR_ARRAY", []))
            start += step
        self.call("ChunkAccessor.Release", {"strAccessor": accessor})
        return {"total": total, "items": items}


HOST_FIELDS = ["KLHST_WKS_HOSTNAME", "KLHST_WKS_DN", "KLHST_WKS_FQDN", "KLHST_WKS_OS_NAME",
               "KLHST_WKS_LAST_VISIBLE", "KLHST_WKS_GROUPID", "KLHST_WKS_STATUS", "KLHST_WKS_IP_LONG"]  # TODO-verify list


def ip_from_long(v):
    try:
        v = int(v)
        return ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))
    except (TypeError, ValueError):
        return v


# ---------------- KATA / KEDR (response_api + scanner API, client-certificate auth) ----------------
def kata(method, path, params=None, body=None):
    ctx = ssl_ctx("KATA")
    ctx.load_cert_chain(env("KATA_CERT"), env("KATA_KEY"))
    url = env("KATA_URL").rstrip("/") + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    return http(method, url, {"Accept": "application/json"}, body, ctx)


def kata_ext():
    return urllib.parse.quote(env("KATA_EXTERNAL_ID"), safe="")


# ---------------- TI ----------------
def tip(kind, value, sections):
    params = {"sections": sections} if sections else {}
    v = urllib.parse.quote(value, safe="") if kind == "url" else urllib.parse.quote(value, safe="")
    url = f"https://tip.kaspersky.com/api/{kind}/{v}" + ("?" + urllib.parse.urlencode(params) if params else "")
    return http("GET", url, {"Authorization": f"Bearer {env('KTIP_TOKEN')}", "Accept": "application/json"})


def opentip(kind, value):
    url = f"https://opentip.kaspersky.com/api/v1/search/{kind}?" + urllib.parse.urlencode({"request": value})
    return http("GET", url, {"x-api-key": env("OPENTIP_API_KEY")})


def main():
    p = argparse.ArgumentParser(description="Kaspersky (KUMA, KSC, TIP, OpenTIP) read-mostly CLI for agents")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("kuma-alerts", help="KUMA: search alerts (GET /api/v1/alerts)")
    a.add_argument("--since", default="24h")
    a.add_argument("--status", action="append", help="new|assigned|escalated|closed (repeatable)")
    a.add_argument("--name", help="PCRE on alert name")
    a.add_argument("--tenant", action="append")
    a.add_argument("--with-events", action="store_true")
    a.add_argument("--limit", type=int, default=250)
    g = sub.add_parser("kuma-alert", help="KUMA: one alert with events and affected assets/accounts")
    g.add_argument("id")
    e = sub.add_parser("kuma-events", help="KUMA: SQL event search (POST /api/v1/events)")
    e.add_argument("sql", help="SELECT ... FROM events WHERE ... LIMIT <=1000")
    e.add_argument("--since", default="24h")
    e.add_argument("--cluster", help="storage ClusterID (needed if several clusters)")
    s = sub.add_parser("kuma-assets", help="KUMA: search assets")
    for f in ("name", "fqdn", "ip", "mac"):
        s.add_argument(f"--{f}")
    s.add_argument("--limit", type=int, default=250)
    c = sub.add_parser("kuma-close-alert", help="KUMA: close alert (R*, alert state only)")
    c.add_argument("id")
    c.add_argument("--reason", required=True, help='e.g. "responded", "incorrect data", "incorrect correlation rule"')
    c.add_argument("--execute", action="store_true")
    c.add_argument("--confirm")

    h = sub.add_parser("ksc-hosts", help="KSC: HostGroup.FindHosts")
    h.add_argument("--filter", default="", help='KSC filter, e.g. (KLHST_WKS_DN = "WS-01*")')
    h.add_argument("--name", help="shortcut: display-name prefix")
    h.add_argument("--limit", type=int, default=200)
    hi = sub.add_parser("ksc-host", help="KSC: HostGroup.GetHostInfo (KSC host id = KLHST_WKS_HOSTNAME)")
    hi.add_argument("host_id")
    ev = sub.add_parser("ksc-host-events", help="KSC: events for a host (EventProcessingFactory)")
    ev.add_argument("host_id")
    ev.add_argument("--product", default="KES", help="product code, e.g. KES (TODO-verify)")
    ev.add_argument("--version", default="11.0.0.0", help="product version string (TODO-verify)")
    ev.add_argument("--limit", type=int, default=200)
    t = sub.add_parser("ksc-host-tasks", help="KSC: Tasks.GetAllTasksOfHost")
    t.add_argument("host_id")
    t.add_argument("--domain", default="", help="strDomainName (TODO-verify)")
    rt = sub.add_parser("ksc-run-task", help="KSC: Tasks.RunTask (tier C if the task isolates/scans/deletes)")
    rt.add_argument("task_id")
    rt.add_argument("--execute", action="store_true")
    rt.add_argument("--confirm")

    ks = sub.add_parser("kata-sensors", help="KATA: hosts with Endpoint Agent (GET response_api/v1/<ext>/sensors)")
    ks.add_argument("--ip")
    ks.add_argument("--host", help="case-sensitive host name")
    ks.add_argument("--sensor-id")
    kd = sub.add_parser("kata-detects", help="KATA: alerts (GET scanner/v1/sensors/<ext>/detects)")
    kd.add_argument("--detect-type", help="comma list: am,sb,yara,url_reputation,ids,NDR_Ids,NDR_External")
    kd.add_argument("--limit", type=int, default=1000, help="1-10000")
    kd.add_argument("--token", help="continuation token from a previous call (skips alerts already returned)")
    kg = sub.add_parser("kata-settings", help="KATA: isolation / prevention state of a host")
    kg.add_argument("sensor_id")
    kg.add_argument("--type", choices=["network_isolation", "prevention"], default="network_isolation")
    ki = sub.add_parser("kata-isolate", help="KATA: TIER C enable network isolation (dry run unless --execute --confirm <sensor_id>)")
    ki.add_argument("sensor_id")
    ki.add_argument("--hours", type=int, default=2, help="auto turn-off after N hours")
    ki.add_argument("--execute", action="store_true")
    ki.add_argument("--confirm")
    kr = sub.add_parser("kata-release", help="KATA: TIER C disable network isolation (dry run unless --execute --confirm <sensor_id>)")
    kr.add_argument("sensor_id")
    kr.add_argument("--execute", action="store_true")
    kr.add_argument("--confirm")

    for name, kinds, hlp in [("tip", ["hash", "ip", "domain", "url"], "Threat Intelligence Portal lookup (bearer)"),
                             ("opentip", ["hash", "ip", "domain", "url"], "OpenTIP lookup (x-api-key)")]:
        q = sub.add_parser(name, help=hlp)
        q.add_argument("kind", choices=kinds)
        q.add_argument("value")
        if name == "tip":
            q.add_argument("--sections", help="comma list, e.g. Zone,DetectionsInfo,DataFeeds")

    args = p.parse_args()

    if args.cmd == "kuma-alerts":
        params = [("from", rfc3339(since_epoch(args.since))), ("to", rfc3339(time.time()))]
        params += [("status", s) for s in (args.status or [])] + [("TenantID", t) for t in (args.tenant or [])]
        if args.name:
            params.append(("name", args.name))
        if args.with_events:
            params += [("withEvents", ""), ("withAffected", "")]
        out(kuma_paged("/api/v1/alerts", params, args.limit))
    elif args.cmd == "kuma-alert":
        out(kuma("GET", "/api/v1/alerts", [("id", args.id), ("withEvents", ""), ("withAffected", "")]))
    elif args.cmd == "kuma-events":
        if "limit" not in args.sql.lower():
            die("KUMA requires a LIMIT clause (max 1000)")
        body = {"period": {"from": rfc3339(since_epoch(args.since)), "to": rfc3339(time.time())},
                "sql": args.sql, "rawTimestamps": False, "emptyFields": False}
        if args.cluster:
            body["ClusterID"] = args.cluster
        out(kuma("POST", "/api/v1/events", body=body))
    elif args.cmd == "kuma-assets":
        params = [(f, getattr(args, f)) for f in ("name", "fqdn", "ip", "mac") if getattr(args, f)]
        out(kuma_paged("/api/v1/assets", params, args.limit))
    elif args.cmd == "kuma-close-alert":
        body = {"id": args.id, "reason": args.reason}
        gate(args, args.id, {"method": "POST", "path": "/api/v1/alerts/close", "body": body})
        out(kuma("POST", "/api/v1/alerts/close", body=body))
    elif args.cmd == "ksc-run-task":
        gate(args, args.task_id, {"method": "POST", "path": "/api/v1.0/Tasks.RunTask",
                                  "body": {"strTask": args.task_id},
                                  "warning": "check the task type first (Tasks.GetTask): isolation/scan/delete tasks are tier C/D"})
        k = KSC()
        try:
            out(k.call("Tasks.RunTask", {"strTask": args.task_id}))
        finally:
            k.end()
    elif args.cmd.startswith("ksc-"):
        k = KSC()
        try:
            if args.cmd == "ksc-hosts":
                flt = args.filter or (f'(KLHST_WKS_DN = "{args.name}*")' if args.name else "")
                r = k.call("HostGroup.FindHosts", {"wstrFilter": flt, "vecFieldsToReturn": HOST_FIELDS,
                                                   "vecFieldsToOrder": [], "pParams": {}, "lMaxLifeTime": 300})
                acc = r.get("strAccessor") or die(f"no accessor: {r}")
                res = k.chunks(acc, args.limit)
                for it in res["items"]:
                    v = it.get("value", it)
                    if isinstance(v, dict) and "KLHST_WKS_IP_LONG" in v:
                        v["ip"] = ip_from_long(v["KLHST_WKS_IP_LONG"])
                out(res)
            elif args.cmd == "ksc-host":
                out(k.call("HostGroup.GetHostInfo", {"strHostName": args.host_id, "pFields2Return": HOST_FIELDS}))
            elif args.cmd == "ksc-host-events":
                r = k.call("EventProcessingFactory.CreateEventProcessingForHost",
                           {"strHostName": args.host_id, "strProduct": args.product, "strVersion": args.version,
                            "vecFieldsToReturn": ["event_type", "event_type_display_name", "rise_time",
                                                  "task_display_name", "severity", "event_db_id"],  # TODO-verify
                            "vecFieldsToOrder": [], "lifetimeSec": 300})
                it = r.get("strIteratorId") or die(f"no iterator: {r}")
                total = k.call("EventProcessing.GetRecordCount", {"strIteratorId": it}).get("PxgRetVal", 0)
                end = min(total, args.limit)
                rng = k.call("EventProcessing.GetRecordRange", {"strIteratorId": it, "nStart": 0, "nEnd": end})
                k.call("EventProcessing.ReleaseIterator", {"strIteratorId": it})
                out({"total": total, "events": (rng.get("pParamsEvents") or {}).get("KLEVP_EVENT_RANGE_ARRAY", rng)})
            elif args.cmd == "ksc-host-tasks":
                out(k.call("Tasks.GetAllTasksOfHost", {"strDomainName": args.domain, "strHostName": args.host_id}))
        finally:
            k.end()
    elif args.cmd == "kata-sensors":
        params = {k: v for k, v in (("ip", args.ip), ("host", args.host), ("sensor_id", args.sensor_id)) if v}
        out(kata("GET", f"/kata/response_api/v1/{kata_ext()}/sensors", params))
    elif args.cmd == "kata-detects":
        params = {"limit": max(1, min(10000, args.limit))}
        if args.detect_type:
            params["detect_type"] = args.detect_type
        if args.token:
            params["token"] = args.token
        out(kata("GET", f"/kata/scanner/v1/sensors/{kata_ext()}/detects", params))
    elif args.cmd == "kata-settings":
        out(kata("GET", f"/kata/response_api/v1/{kata_ext()}/settings",
                 {"sensor_id": args.sensor_id, "settings_type": args.type}))
    elif args.cmd in ("kata-isolate", "kata-release"):
        ext = urllib.parse.quote(os.environ.get("KATA_EXTERNAL_ID", "<KATA_EXTERNAL_ID>"), safe="<>_")
        path = f"/kata/response_api/v1/{ext}/settings"
        params = {"sensor_id": args.sensor_id, "settings_type": "network_isolation"}
        if args.cmd == "kata-isolate":
            if not 1 <= args.hours <= 9999:
                die("--hours must be 1..9999")
            body = {"settings": {"autoTurnoffTimeoutInSec": args.hours * 3600}}
            gate(args, args.sensor_id, {"method": "POST", "path": path, "params": params, "body": body, "tier": "C",
                                        "rollback": f"kata-release {args.sensor_id}"})
            out(kata("POST", path, params, body))
        else:
            gate(args, args.sensor_id, {"method": "DELETE", "path": path, "params": params, "tier": "C"})
            out(kata("DELETE", path, params))
    elif args.cmd == "tip":
        out(tip(args.kind, args.value, args.sections))
    elif args.cmd == "opentip":
        out(opentip(args.kind, args.value))


if __name__ == "__main__":
    main()
