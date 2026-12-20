#!/usr/bin/env python3
"""crowdstrike_falcon_api.py - small read-first CLI for the CrowdStrike Falcon API.

Status: NOT tested against a live tenant. Endpoints confirmed in the official API reference
(https://developer.crowdstrike.com/api-reference/) and the FalconPy SDK endpoint tables
(https://github.com/CrowdStrike/falconpy), checked 2026-12.

Environment:
  FALCON_CLIENT_ID, FALCON_CLIENT_SECRET   API client (use a read-only client by default)
  FALCON_BASE_URL                          default https://api.crowdstrike.com (US-2/EU-1/GOV differ)

Scopes needed per subcommand:
  alerts, alert       Alerts: read
  hosts, host         Hosts: read
  search              NGSIEM: read (+ write to start query jobs, TODO-verify)
  vulns               Vulnerabilities: read
  iocs                IOC Management: read
  ioc-prevalence      IOCs: read
  contain, lift-containment (tier C)   Hosts: write  -- use a separate response client

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Response actions print a dry run unless --execute and --confirm <aid> are both given.
Standard library only.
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

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class Falcon:
    def __init__(self):
        self.base = os.environ.get("FALCON_BASE_URL", "https://api.crowdstrike.com").rstrip("/")
        self.cid = os.environ.get("FALCON_CLIENT_ID")
        self.secret = os.environ.get("FALCON_CLIENT_SECRET")
        if not self.cid or not self.secret:
            die("FALCON_CLIENT_ID and FALCON_CLIENT_SECRET must be set")
        self.token = None
        self.token_exp = 0

    def _auth(self):
        if self.token and time.time() < self.token_exp - 60:
            return
        data = urllib.parse.urlencode({"client_id": self.cid, "client_secret": self.secret}).encode()
        req = urllib.request.Request(self.base + "/oauth2/token", data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Accept": "application/json", "User-Agent": UA})
        body = self._send(req, auth=False)
        self.token = body.get("access_token")
        if not self.token:
            die("token request returned no access_token")
        self.token_exp = time.time() + int(body.get("expires_in", 1799))

    def _send(self, req, auth=True):
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    wait = 2 ** attempt
                    retry_at = e.headers.get("X-RateLimit-RetryAfter")
                    if retry_at and retry_at.isdigit():
                        wait = max(1, min(60, int(retry_at) - int(time.time())))
                    print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("gave up after %d retries" % MAX_RETRIES)

    def call(self, method, path, params=None, body=None):
        self._auth()
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json", "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        return self._send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def query_ids(self, path, fql, limit, page=500):
        """Offset pagination over a queries/* endpoint."""
        ids, offset = [], 0
        while len(ids) < limit:
            params = {"limit": min(page, limit - len(ids)), "offset": offset}
            if fql:
                params["filter"] = fql
            r = self.call("GET", path, params)
            batch = r.get("resources") or []
            ids.extend(batch)
            total = ((r.get("meta") or {}).get("pagination") or {}).get("total", 0)
            offset += len(batch)
            if not batch or offset >= total:
                break
        return ids


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def fql_quote(value):
    return value.replace("\\", "\\\\").replace("'", "\\'")


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def cmd_alerts(f, a):
    fql = "created_timestamp:>'%s'" % since_to_iso(a.since)
    if a.min_severity:
        fql += "+severity:>=%d" % a.min_severity
    if a.status:
        fql += "+status:'%s'" % fql_quote(a.status)
    if a.filter:
        fql += "+" + a.filter
    ids = f.query_ids("/alerts/queries/alerts/v2", fql, a.limit)
    out = []
    for part in chunks(ids, 100):
        out.extend(f.call("POST", "/alerts/entities/alerts/v2", body={"composite_ids": part}).get("resources") or [])
    return {"filter": fql, "count": len(out), "alerts": out}


def cmd_alert(f, a):
    return f.call("POST", "/alerts/entities/alerts/v2", body={"composite_ids": [a.id]}).get("resources") or []


def host_details(f, ids):
    out = []
    for part in chunks(ids, 100):
        out.extend(f.call("GET", "/devices/entities/devices/v2", {"ids": part}).get("resources") or [])
    return out


def cmd_hosts(f, a):
    ids = f.query_ids("/devices/queries/devices/v1", a.filter, a.limit)
    return {"filter": a.filter, "count": len(ids), "hosts": host_details(f, ids)}


def cmd_host(f, a):
    ident = a.id
    if not re.fullmatch(r"[0-9a-fA-F]{32}", ident):
        ids = f.query_ids("/devices/queries/devices/v1", "hostname:'%s'" % fql_quote(ident), 10)
        if not ids:
            die("no host found for %s" % ident, 2)
    else:
        ids = [ident]
    return host_details(f, ids)


def cmd_search(f, a):
    repo = urllib.parse.quote(a.repository, safe="")
    body = {"queryString": a.query, "start": a.start, "isLive": False}
    if a.end:
        body["end"] = a.end
    job = f.call("POST", "/humio/api/v1/repositories/%s/queryjobs" % repo, body=body)
    job_id = job.get("id")
    if not job_id:
        die("query job not created: %s" % json.dumps(job)[:500])
    path = "/humio/api/v1/repositories/%s/queryjobs/%s" % (repo, urllib.parse.quote(job_id, safe=""))
    deadline = time.time() + a.timeout
    while True:
        r = f.call("GET", path)
        if r.get("done"):
            events = r.get("events") or []
            return {"query": a.query, "repository": a.repository, "count": len(events), "events": events[: a.limit]}
        if time.time() > deadline:
            try:
                f.call("DELETE", path)
            except SystemExit:
                pass
            die("search timed out after %ss (narrow the query or time range)" % a.timeout)
        time.sleep(2)


def cmd_vulns(f, a):
    out, after = [], None
    while len(out) < a.limit:
        params = {"filter": a.filter, "limit": min(400, a.limit - len(out)), "facet": ["host_info", "cve"]}
        if after:
            params["after"] = after
        r = f.call("GET", "/spotlight/combined/vulnerabilities/v1", params)
        batch = r.get("resources") or []
        out.extend(batch)
        after = ((r.get("meta") or {}).get("pagination") or {}).get("after")
        if not batch or not after:
            break
    return {"filter": a.filter, "count": len(out), "vulnerabilities": out}


def cmd_iocs(f, a):
    out, offset = [], 0
    while len(out) < a.limit:
        params = {"limit": min(500, a.limit - len(out)), "offset": offset}
        if a.filter:
            params["filter"] = a.filter
        r = f.call("GET", "/iocs/combined/indicator/v1", params)
        batch = r.get("resources") or []
        out.extend(batch)
        offset += len(batch)
        total = ((r.get("meta") or {}).get("pagination") or {}).get("total", 0)
        if not batch or offset >= total:
            break
    return {"filter": a.filter, "count": len(out), "iocs": out}


def cmd_ioc_prevalence(f, a):
    params = {"type": a.type, "value": a.value}
    count = f.call("GET", "/indicators/aggregates/devices-count/v1", params).get("resources") or []
    devices = f.call("GET", "/indicators/queries/devices/v1", dict(params, limit=100)).get("resources") or []
    return {"type": a.type, "value": a.value, "count": count, "device_ids": devices}


def cmd_containment(f, a, action):
    plan = {"action": action, "tier": "C", "method": "POST",
            "endpoint": "/devices/entities/devices-actions/v2?action_name=" + action, "ids": [a.aid]}
    if not a.execute or a.confirm != a.aid:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % a.aid
        return plan
    r = f.call("POST", "/devices/entities/devices-actions/v2", {"action_name": action}, {"ids": [a.aid]})
    return {"executed": True, "request": plan, "response": r,
            "verify": "run `host %s` and check status (contained / normal)" % a.aid}


def main():
    p = argparse.ArgumentParser(description="CrowdStrike Falcon API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="list alerts (Alerts API v2)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--min-severity", type=int, default=0, help="1-100, e.g. 70 for high+")
    s.add_argument("--status", help="new | in_progress | closed | reopened")
    s.add_argument("--filter", help="extra FQL, ANDed")

    s = sub.add_parser("alert", help="get one alert by composite ID")
    s.add_argument("id")

    s = sub.add_parser("hosts", help="search hosts by FQL")
    s.add_argument("--filter", default=None, help="e.g. \"platform_name:'Windows'\"")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("host", help="host details by AID or hostname")
    s.add_argument("id")

    s = sub.add_parser("search", help="Next-Gen SIEM CQL search")
    s.add_argument("query")
    s.add_argument("--repository", default="search-all")
    s.add_argument("--start", default="24h", help="LogScale relative time (24h, 7d) or epoch ms")
    s.add_argument("--end", default=None)
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("--timeout", type=int, default=120)

    s = sub.add_parser("vulns", help="Spotlight vulnerabilities (FQL filter required)")
    s.add_argument("--filter", required=True, help="e.g. \"status:'open'+cve.id:'CVE-2024-3400'\"")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("iocs", help="custom IOCs")
    s.add_argument("--filter", default=None)
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("ioc-prevalence", help="hosts that observed an indicator")
    s.add_argument("--type", required=True, choices=["sha256", "md5", "domain", "ipv4", "ipv6"])
    s.add_argument("--value", required=True)

    for name in ("contain", "lift-containment"):
        s = sub.add_parser(name, help="TIER C: %s a host (dry run unless --execute --confirm <aid>)" % name)
        s.add_argument("aid")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default=None, help="must equal the AID")

    a = p.parse_args()
    f = Falcon()
    handlers = {
        "alerts": cmd_alerts, "alert": cmd_alert, "hosts": cmd_hosts, "host": cmd_host,
        "search": cmd_search, "vulns": cmd_vulns, "iocs": cmd_iocs, "ioc-prevalence": cmd_ioc_prevalence,
        "contain": lambda f_, a_: cmd_containment(f_, a_, "contain"),
        "lift-containment": lambda f_, a_: cmd_containment(f_, a_, "lift_containment"),
    }
    print(json.dumps(handlers[a.cmd](f, a), indent=2, default=str))


if __name__ == "__main__":
    main()
