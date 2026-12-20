#!/usr/bin/env python3
"""trellix_api.py - small read-first CLI for Trellix EDR, ePO SaaS and Helix APIs.

Status: NOT tested against a live tenant. Endpoints confirmed from Trellix's own sample code
(https://github.com/trellix-enterprise/EDR-Integration-Scripts, .../MVISION_EDR_SampleScript), the Trellix docs
portal (https://docs-dr.trellix.com/docs/edrf-apis) and integrations that cite the Trellix Developer Portal
(https://developer.manage.trellix.com/). Helix endpoints from the Cortex XSOAR FireEyeHelix integration. Checked 2026-12.

Environment (Trellix cloud: EDR + ePO SaaS):
  TRELLIX_CLIENT_ID, TRELLIX_CLIENT_SECRET   IAM client credentials (read client by default)
  TRELLIX_API_KEY                            sent as x-api-key
  TRELLIX_IAM_URL     default https://iam.cloud.trellix.com/iam/v1.0/token
  TRELLIX_API_BASE    default https://api.manage.trellix.com (use the gateway from your onboarding email)
  TRELLIX_SCOPES      default "soc.hts.c soc.hts.r soc.rts.c soc.rts.r soc.qry.pr soc.act.tg epo.device.r epo.evt.r"
Environment (Helix, legacy API key):
  HELIX_BASE_URL      e.g. https://apps.fireeye.com/helix/id/<helix_id>
  HELIX_API_KEY       sent as x-fireeye-api-key

Scopes per subcommand (TODO-verify exact mapping in your Developer Portal):
  threats, threat, alerts, actions     soc.act.tg
  rts                                  soc.rts.c, soc.rts.r
  hsearch                              soc.hts.c, soc.hts.r
  epo-devices, epo-device, epo-events  epo.device.r, epo.evt.r
  threat-remediate (tier C)            soc.act.tg (+ mi.user.investigate) -- use a separate response client

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
The response action prints a dry run unless --execute and --confirm <threat_id> are both given.
Standard library only.
"""
import argparse
import base64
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
PAGE = 500
DEFAULT_SCOPES = "soc.hts.c soc.hts.r soc.rts.c soc.rts.r soc.qry.pr soc.act.tg epo.device.r epo.evt.r"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send(req, opener=None):
    """Send a request; returns (status, parsed_body). Retries on 429."""
    opener = opener or urllib.request.build_opener()
    for attempt in range(MAX_RETRIES):
        try:
            with opener.open(req, timeout=60) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            if e.code == 303:
                return 303, {}
            if e.code == 429 and attempt < MAX_RETRIES - 1:
                ra = e.headers.get("Retry-After")
                wait = int(ra) if ra and ra.isdigit() else 2 ** attempt
                wait = max(1, min(120, wait))
                print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                time.sleep(wait)
                continue
            detail = e.read().decode("utf-8", "replace")[:2000]
            die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
    die("gave up after %d retries" % MAX_RETRIES)


class TrellixCloud:
    def __init__(self):
        self.base = os.environ.get("TRELLIX_API_BASE", "https://api.manage.trellix.com").rstrip("/")
        self.iam = os.environ.get("TRELLIX_IAM_URL", "https://iam.cloud.trellix.com/iam/v1.0/token")
        self.cid = os.environ.get("TRELLIX_CLIENT_ID")
        self.secret = os.environ.get("TRELLIX_CLIENT_SECRET")
        self.api_key = os.environ.get("TRELLIX_API_KEY")
        self.scopes = os.environ.get("TRELLIX_SCOPES", DEFAULT_SCOPES)
        if not (self.cid and self.secret and self.api_key):
            die("TRELLIX_CLIENT_ID, TRELLIX_CLIENT_SECRET and TRELLIX_API_KEY must be set")
        self.token, self.token_exp = None, 0

    def _auth(self):
        if self.token and time.time() < self.token_exp - 60:
            return
        basic = base64.b64encode(("%s:%s" % (self.cid, self.secret)).encode()).decode()
        data = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": self.scopes}).encode()
        req = urllib.request.Request(self.iam, data=data, method="POST", headers={
            "Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json", "User-Agent": UA})
        _, body = send(req)
        self.token = body.get("access_token")
        if not self.token:
            die("token request returned no access_token")
        self.token_exp = time.time() + int(body.get("expires_in", 600))

    def call(self, method, path, params=None, body=None, follow=True):
        self._auth()
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params, safe="[]")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "x-api-key": self.api_key,
            "Content-Type": "application/vnd.api+json", "Accept": "application/vnd.api+json", "User-Agent": UA})
        return send(req, None if follow else urllib.request.build_opener(NoRedirect))

    def paged(self, path, params, limit):
        out, offset = [], 0
        while len(out) < limit:
            p = dict(params)
            p["page[limit]"] = min(PAGE, limit - len(out))
            p["page[offset]"] = offset
            _, r = self.call("GET", path, p)
            batch = r.get("data") or []
            out.extend(batch)
            offset += len(batch)
            if not batch or not (r.get("links") or {}).get("next"):
                break
        return out


def since_dt(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    return datetime.now(timezone.utc) - {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]


def epoch_ms(dt):
    return int(dt.timestamp() * 1000)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


SEVERITIES = ["s0", "s1", "s2", "s3", "s4", "s5"]


def cmd_threats(t, a):
    flt = {"severities": SEVERITIES[a.min_severity:], "scoreRange": [a.min_score]}
    params = {"sort": "-lastDetected", "filter": json.dumps(flt), "from": epoch_ms(since_dt(a.since))}
    data = t.paged("/edr/v2/threats", params, a.limit)
    return {"filter": flt, "since": a.since, "count": len(data), "threats": data}


def cmd_threat(t, a):
    frm = epoch_ms(since_dt(a.since))
    tid = urllib.parse.quote(a.id, safe="")
    _, threat = t.call("GET", "/edr/v2/threats/%s" % tid)
    hosts = t.paged("/edr/v2/threats/%s/affectedhosts" % tid, {"from": frm}, a.limit)
    dets = t.paged("/edr/v2/threats/%s/detections" % tid, {"from": frm, "sort": "firstDetected"}, a.limit)
    return {"threat": threat.get("data", threat), "affected_hosts": hosts, "detections": dets}


def cmd_alerts(t, a):
    params = {"from": epoch_ms(since_dt(a.since)), "sort": "-detectionDate"}
    if a.filter:
        params["filter"] = a.filter
    data = t.paged("/edr/v2/alerts", params, a.limit)
    return {"since": a.since, "count": len(data), "alerts": data}


def wait_job(t, job_id, timeout):
    deadline = time.time() + timeout
    path = "/edr/v2/searches/queue-jobs/%s" % urllib.parse.quote(str(job_id), safe="")
    while time.time() < deadline:
        status, body = t.call("GET", path, follow=False)
        if status == 303:
            return
        st = ((body.get("data") or {}).get("attributes") or {}).get("status")
        if st and str(st).upper() in ("FAILED", "ERROR", "CANCELED", "CANCELLED"):
            die("search job %s ended with status %s" % (job_id, st))
        time.sleep(5)
    die("search %s not finished after %ss" % (job_id, timeout))


def run_search(t, kind, attrs, limit, timeout):
    typ = "realTimeSearches" if kind == "realtime" else "historicalSearches"
    _, r = t.call("POST", "/edr/v2/searches/%s" % kind, body={"data": {"type": typ, "attributes": attrs}})
    sid = (r.get("data") or {}).get("id")
    if not sid:
        die("search not created: %s" % json.dumps(r)[:500])
    wait_job(t, sid, timeout)
    rows = t.paged("/edr/v2/searches/%s/%s/results" % (kind, urllib.parse.quote(str(sid), safe="")), {}, limit)
    return {"search_id": sid, "type": kind, "query": attrs.get("query"), "count": len(rows), "results": rows}


def cmd_rts(t, a):
    return run_search(t, "realtime", {"query": a.query}, a.limit, a.timeout)


def cmd_hsearch(t, a):
    attrs = {"query": a.query, "startTime": iso(since_dt(a.since)), "endTime": iso(datetime.now(timezone.utc))}
    return run_search(t, "historical", attrs, a.limit, a.timeout)


def cmd_actions(t, a):
    data = t.paged("/edr/v2/remediation/actions", {}, a.limit)
    return {"count": len(data), "actions": data}


def cmd_epo_devices(t, a):
    data = t.paged("/epo/v2/devices", {}, a.limit)
    if a.name:
        needle = a.name.lower()
        data = [d for d in data if needle in json.dumps(d.get("attributes", {})).lower()]
    return {"count": len(data), "devices": data, "note": "name filter applied client-side over fetched pages"}


def cmd_epo_device(t, a):
    _, r = t.call("GET", "/epo/v2/devices/%s" % urllib.parse.quote(a.id, safe=""))
    return r


def cmd_epo_events(t, a):
    flt = json.dumps({"GT": {"timestamp": iso(since_dt(a.since))}})
    data = t.paged("/epo/v2/events", {"filter": flt}, a.limit)
    return {"since": a.since, "count": len(data), "events": data, "note": "ePO SaaS keeps events ~3 days"}


ACTIONS = ["StopProcess", "StopAndRemove", "QuarantineHost", "UnquarantineHost"]


def cmd_threat_remediate(t, a):
    attrs = {"action": a.action, "threatId": a.threat_id, "affectedHostIds": a.host_ids}
    if a.process_name:
        attrs["processName"] = a.process_name
    body = {"data": {"type": "threatRemediation", "attributes": attrs}}
    plan = {"tier": "C", "method": "POST", "endpoint": "/edr/v2/remediation/threat", "body": body}
    if not a.execute or a.confirm != a.threat_id:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % a.threat_id
        return plan
    _, r = t.call("POST", "/edr/v2/remediation/threat", body=body)
    return {"executed": True, "request": plan, "response": r,
            "verify": "run `actions` and check the job; GET /edr/v2/remediation/queue-jobs/<id>"}


class Helix:
    def __init__(self):
        self.base = (os.environ.get("HELIX_BASE_URL") or "").rstrip("/")
        self.key = os.environ.get("HELIX_API_KEY")
        if not self.base or not self.key:
            die("HELIX_BASE_URL (…/helix/id/<id>) and HELIX_API_KEY must be set")

    def call(self, path, params=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        req = urllib.request.Request(url, headers={"x-fireeye-api-key": self.key, "Accept": "application/json",
                                                   "User-Agent": UA})
        return send(req)[1]


def cmd_helix_alerts(h, a):
    out, offset = [], 0
    while len(out) < a.limit:
        want = min(100, a.limit - len(out))
        r = h.call("/api/v3/alerts", {"limit": want, "offset": offset,
                                      "created_at__gte": iso(since_dt(a.since))})
        batch = r.get("results") or []
        out.extend(batch)
        offset += len(batch)
        if len(batch) < want:  # limit/offset paging; stop on a short page
            break
    return {"since": a.since, "count": len(out), "alerts": out}


def cmd_helix_alert(h, a):
    return h.call("/api/v3/alerts/%s" % urllib.parse.quote(a.id, safe=""))


def cmd_helix_search(h, a):
    return h.call("/api/v1/search", {"query": a.query})


def main():
    p = argparse.ArgumentParser(description="Trellix EDR / ePO SaaS / Helix API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("threats", help="EDR threats (aggregated)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--min-severity", type=int, default=0, choices=range(0, 6), help="0-5 for s0..s5")
    s.add_argument("--min-score", type=int, default=30)

    s = sub.add_parser("threat", help="one threat with affected hosts and detections")
    s.add_argument("id")
    s.add_argument("--since", default="30d")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("alerts", help="EDR alerts")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=200)
    s.add_argument("--filter", help='JSON, e.g. {"severities":["s3","s4","s5"]}')

    s = sub.add_parser("rts", help="real-time search on online endpoints (RTS syntax)")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=300)

    s = sub.add_parser("hsearch", help="historical search over stored EDR telemetry")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=300)

    s = sub.add_parser("actions", help="remediation action history")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("epo-devices", help="ePO SaaS devices")
    s.add_argument("--name", help="substring match on attributes (client-side)")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("epo-device", help="ePO SaaS device by ID")
    s.add_argument("id")

    s = sub.add_parser("epo-events", help="ePO SaaS threat events")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("helix-alerts", help="Helix alerts")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("helix-alert", help="Helix alert by ID")
    s.add_argument("id")

    s = sub.add_parser("helix-search", help="Helix MQL search")
    s.add_argument("query")

    s = sub.add_parser("threat-remediate", help="TIER C: remediate a threat (dry run unless --execute --confirm <threat_id>)")
    s.add_argument("--threat-id", required=True)
    s.add_argument("--host-ids", nargs="+", required=True, help="affected-host IDs from `threat <id>`")
    s.add_argument("--action", required=True, choices=ACTIONS)
    s.add_argument("--process-name", default=None)
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal --threat-id")

    a = p.parse_args()
    if a.cmd.startswith("helix-"):
        h = Helix()
        res = {"helix-alerts": cmd_helix_alerts, "helix-alert": cmd_helix_alert,
               "helix-search": cmd_helix_search}[a.cmd](h, a)
    else:
        if a.cmd == "threat-remediate" and not (a.execute and a.confirm == a.threat_id):
            res = cmd_threat_remediate(None, a)  # dry run needs no credentials
        else:
            t = TrellixCloud()
            res = {"threats": cmd_threats, "threat": cmd_threat, "alerts": cmd_alerts, "rts": cmd_rts,
                   "hsearch": cmd_hsearch, "actions": cmd_actions, "epo-devices": cmd_epo_devices,
                   "epo-device": cmd_epo_device, "epo-events": cmd_epo_events,
                   "threat-remediate": cmd_threat_remediate}[a.cmd](t, a)
    print(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    main()
