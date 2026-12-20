#!/usr/bin/env python3
"""forcepoint_api.py - read-first CLI for Forcepoint DLP (REST /dlp/rest/v1) and Forcepoint ONE SSE log exports.

Status: NOT tested against a live tenant or DLP Manager. Endpoints confirmed (checked 2026-12) in:
  DLP REST API v10:     https://help.forcepoint.com/dlp/10/restapi/index.html
  SSE legacy log API:   https://help.forcepoint.com/fpone/sse_admin/prod/oxy_ex-1/deployment_guide/guid-58f76f66-45d3-41ea-bc4b-c43ff220c4ac.html
  Insights Export API:  https://help.forcepoint.com/insights/en-us/userguide/guid-8c9547fd-851d-429c-a8b1-672de556b239.html

Environment:
  FP_DLP_URL              https://<dlp-manager>:<port>            (DLP subcommands)
  FP_DLP_USERNAME/PASSWORD  Application administrator with a view-only DLP role (read)
  FP_DLP_RESPONSE_USERNAME/PASSWORD  separate Application administrator allowed to update incidents (R*)
  FP_DLP_CA_BUNDLE        optional PEM to trust the Manager's certificate (verification is never disabled)
  FP_DLP_TZ_OFFSET        Manager time zone offset in hours (default 0); DLP dates are dd/MM/yyyy HH:mm:ss local
  FP_SSE_URL              default https://portal.bitglass.com      (legacy log export)
  FP_SSE_TOKEN            OAuth token (Settings > API Interface > OAuth, logs permission), sent as Bearer, or
  FP_SSE_USERNAME/PASSWORD  HTTP Basic (sysadmin) as documented on the legacy page
  FP_SSE_CV               collector version "cv" value required by the legacy API (TODO-verify accepted values)
  FP_INSIGHTS_PORTAL      default https://portal.forcepointone.com (token endpoint)
  FP_INSIGHTS_URL         https://<tenant>.insights.forcepointone.com (export endpoint)
  FP_INSIGHTS_API_KEY     Insights API key (X-API-KEY)

Response actions (update-incidents) only run with --execute AND --confirm <exact comma-separated id list>;
otherwise a dry run is printed. RELEASE is not implemented on purpose (it lets blocked data leave).
Standard library only. JSON on stdout, errors on stderr, non-zero exit on failure.
"""
import argparse
import base64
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

UA = "defensive-ai-agents-forcepoint/1.0"
MAX_RETRIES = 5
DLP_MAX = 10000          # documented max incidents per Get Incidents response
ID_LIST_MAX = 1000       # documented max ids / event_ids / incident_keys per request
UPDATE_ACTIONS = ("STATUS", "SEVERITY", "ASSIGN_TO", "ADD_COMMENT", "TAG", "FALSE_POSITIVE")  # RELEASE excluded


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def warn(msg):
    print(json.dumps({"warning": msg}), file=sys.stderr)


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        die(f"set {name}")
    return val


def parse_time(value):
    """'24h', '7d', '30m' or ISO 8601 -> aware UTC datetime."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return datetime.now(timezone.utc) - {"m": timedelta(minutes=n), "h": timedelta(hours=n),
                                              "d": timedelta(days=n)}[unit]
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        die(f"bad time {value!r}: use 24h, 7d or ISO 8601")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def ssl_context():
    cafile = os.environ.get("FP_DLP_CA_BUNDLE")
    return ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()


def send(method, url, headers=None, body=None, ok_codes=(), ctx=None):
    """Return (status, parsed_json_or_text). Retries 429/5xx with Retry-After or exponential backoff."""
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Accept": "application/json", "User-Agent": UA}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=120, context=ctx) as r:
                raw = r.read()
                try:
                    return r.status, (json.loads(raw) if raw else None)
                except ValueError:
                    return r.status, raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in ok_codes:
                return e.code, None
            if (e.code == 429 or e.code >= 500) and attempt < MAX_RETRIES:
                ra = e.headers.get("Retry-After") or ""
                wait = int(ra) if ra.isdigit() else 2 ** attempt
                if e.code == 429 and "X-RateLimit-Remaining" in e.headers and e.headers.get("X-RateLimit-Remaining") == "0":
                    die(f"daily quota exhausted for this log type ({e.headers.get('X-RateLimit-Limit')}/day); resets 00:00 UTC")
                warn(f"HTTP {e.code}, retrying in {min(wait, 60)}s")
                time.sleep(min(wait, 60))
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


# ---------------- Forcepoint DLP (Security Manager REST) ----------------

class DLP:
    def __init__(self, response=False):
        self.base = env("FP_DLP_URL", required=True).rstrip("/")
        if not self.base.startswith("https://"):
            die("FP_DLP_URL must start with https://")
        prefix = "FP_DLP_RESPONSE_" if response else "FP_DLP_"
        self.user = env(prefix + "USERNAME", required=True)
        self.password = env(prefix + "PASSWORD", required=True)
        self.ctx = ssl_context()
        self.token, self.exp = None, 0
        self.tz = timezone(timedelta(hours=float(env("FP_DLP_TZ_OFFSET", "0"))))

    def _refresh(self):
        # Step 1: refresh token (headers username/password). Step 2: access token (header refresh-token: Bearer ...).
        _, r = send("POST", self.base + "/dlp/rest/v1/auth/refresh-token",
                    {"username": self.user, "password": self.password}, ctx=self.ctx)
        refresh = (r or {}).get("refresh_token") if isinstance(r, dict) else None
        if not refresh:
            die("no refresh_token in response (is this an Application administrator?)")
        _, a = send("POST", self.base + "/dlp/rest/v1/auth/access-token",
                    {"refresh-token": "Bearer " + refresh}, ctx=self.ctx)
        self.token = (a or {}).get("access_token") if isinstance(a, dict) else None
        if not self.token:
            die("no access_token in response")
        ttl = int((a or {}).get("access_expires_in") or 900)   # documented 15 min in v10.x
        self.exp = time.time() + max(60, ttl - 60)

    def call(self, method, path, body=None, params=None, ok_codes=()):
        if not self.token or time.time() > self.exp:
            self._refresh()
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        return send(method, url, {"Authorization": "Bearer " + self.token}, body, ok_codes, self.ctx)

    def fmt(self, dt):
        return dt.astimezone(self.tz).strftime("%d/%m/%Y %H:%M:%S")

    def incidents(self, start, end, filters, limit, seen=None, depth=0):
        """Get incidents; halve the window when the 10,000 cap is hit."""
        seen = seen if seen is not None else {}
        body = dict(filters, from_date=self.fmt(start), to_date=self.fmt(end))
        status, r = self.call("POST", "/dlp/rest/v1/incidents", body, ok_codes=(420,))
        items = (r or {}).get("incidents", []) if status != 420 and isinstance(r, dict) else []
        total = (r or {}).get("total_count", len(items)) if isinstance(r, dict) else 0
        if (len(items) >= DLP_MAX or (total and total > len(items))) and end - start > timedelta(minutes=1) and depth < 20:
            mid = start + (end - start) / 2
            warn(f"window {self.fmt(start)}..{self.fmt(end)} hit the cap ({total}); splitting")
            self.incidents(start, mid, filters, limit, seen, depth + 1)
            if len(seen) < limit:
                self.incidents(mid, end, filters, limit, seen, depth + 1)
            return seen
        for inc in items:
            seen.setdefault((inc.get("id"), inc.get("partition_index"), inc.get("event_id")), inc)
        return seen


def cmd_incidents(a):
    dlp = DLP()
    filters = {"type": a.type, "sort_by": a.sort_by}
    for key in ("status", "severity", "action", "policies", "channel", "source", "destination",
                "assigned_to", "tag", "detected_by", "analyzed_by", "endpoint_type"):
        val = getattr(a, key)
        if val:
            filters[key] = val
    start = parse_time(a.since)
    end = parse_time(a.until) if a.until else datetime.now(timezone.utc)
    found = dlp.incidents(start, end, filters, a.limit)
    out = list(found.values())[: a.limit]
    emit({"type": a.type, "window_utc": [start.isoformat(), end.isoformat()],
          "manager_tz_offset_h": env("FP_DLP_TZ_OFFSET", "0"), "count": len(out), "incidents": out})


def split_ids(value):
    ids = [x.strip() for x in value.split(",") if x.strip()]
    if len(ids) > ID_LIST_MAX:
        die(f"max {ID_LIST_MAX} ids per request")
    return ids


def cmd_incident_ids(a):
    dlp = DLP()
    key = "event_ids" if a.event_ids else "ids"
    raw = a.event_ids or a.ids
    if not raw:
        die("give --ids or --event-ids")
    body = {"type": a.type, key: [int(x) if x.isdigit() else x for x in split_ids(raw)]}
    status, r = dlp.call("POST", "/dlp/rest/v1/incidents", body, ok_codes=(420,))
    emit(r if status != 420 else {"incidents": [], "note": "420: no incidents found"})


POLICY_PATHS = {
    "policies": ("/dlp/rest/v1/policy/enabled-names", ("type",)),
    "policy-rules": ("/dlp/rest/v1/policy/rules", ("policyName",)),
    "severity-action": ("/dlp/rest/v1/policy/rules/severity-action", ("policyName",)),
    "source-destination": ("/dlp/rest/v1/policy/rules/source-destination", ("policyName",)),
    "exceptions": ("/dlp/rest/v1/policy/rules/exceptions/all", ("type",)),
    "exception": ("/dlp/rest/v1/policy/rules/exceptions", ("type", "policyName", "ruleName")),
}


def cmd_policy(a):
    path, keys = POLICY_PATHS[a.cmd]
    params = {k: getattr(a, k) for k in keys if getattr(a, k, None)}
    emit(DLP().call("GET", path, params=params)[1])


def cmd_update(a):
    if a.action == "RELEASE":
        die("RELEASE is not supported by this tool: it releases blocked or quarantined data")
    raw = a.event_ids or a.incident_keys
    if not raw:
        die("give --incident-keys id[:partition_index],... or --event-ids")
    body = {"type": a.type, "action_type": a.action}
    if a.value is not None:
        body["value"] = a.value
    if a.comment:
        body["comment"] = a.comment
    if a.event_ids:
        body["event_ids"] = [int(x) if x.isdigit() else x for x in split_ids(a.event_ids)]
    else:
        keys = []
        for item in split_ids(a.incident_keys):
            iid, _, part = item.partition(":")
            k = {"incident_id": int(iid) if iid.isdigit() else iid}
            if part:
                k["partition_index"] = int(part) if part.isdigit() else part
            keys.append(k)
        body["incident_keys"] = keys
        if a.scan_partitions:
            body["scan_partitions"] = a.scan_partitions
    if a.action != "ADD_COMMENT" and a.value is None:
        die("--value is required for this action")
    if a.action == "ADD_COMMENT" and not a.comment:
        die("--comment is required for ADD_COMMENT")
    plan = {"action": "update-incidents", "capability": "dlp.update_incident", "tier": "R*",
            "method": "POST", "path": "/dlp/rest/v1/incidents/update", "body": body, "target": raw}
    if not a.execute or a.confirm != raw:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm '<exact same id list>' after approval.")
        emit(plan)
        return
    _, r = DLP(response=True).call("POST", "/dlp/rest/v1/incidents/update", body)
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(), result=r)
    emit(plan)


# ---------------- Forcepoint ONE SSE legacy log export ----------------

def cmd_sse_logs(a):
    base = env("FP_SSE_URL", "https://portal.bitglass.com").rstrip("/")
    token = os.environ.get("FP_SSE_TOKEN")
    if token:
        auth = "Bearer " + token
    else:
        user, pw = env("FP_SSE_USERNAME", required=True), env("FP_SSE_PASSWORD", required=True)
        auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    cv = a.cv or env("FP_SSE_CV", required=True)
    params = {"cv": cv, "responseformat": "json", "type": a.type,
              "startdate": parse_time(a.since).strftime("%Y-%m-%dT%H:%M:%SZ")}
    out, pages = [], 0
    while len(out) < a.limit and pages < a.max_pages:
        url = base + "/api/bitglassapi/logs/v1/?" + urllib.parse.urlencode(params)
        _, r = send("POST", url, {"Authorization": auth})
        pages += 1
        if not isinstance(r, dict):
            die("unexpected response (expected JSON)")
        data = (r.get("response") or {}).get("data") or []
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except ValueError:
                data = [data]
        out.extend(data if isinstance(data, list) else [data])
        token_next = r.get("nextpagetoken")
        if not data or not token_next:
            break
        params = {"cv": cv, "responseformat": "json", "type": a.type, "nextpagetoken": token_next}
    emit({"type": a.type, "pages": pages, "count": len(out[: a.limit]), "records": out[: a.limit],
          "nextpagetoken": params.get("nextpagetoken")})


# ---------------- Forcepoint Insights export ----------------

def cmd_insights(a):
    portal = env("FP_INSIGHTS_PORTAL", "https://portal.forcepointone.com").rstrip("/")
    base = env("FP_INSIGHTS_URL", required=True).rstrip("/")
    _, t = send("POST", portal + "/api/apikeys/token", {"X-API-KEY": env("FP_INSIGHTS_API_KEY", required=True)})
    token = (t.get("access_token") or t.get("token")) if isinstance(t, dict) else None
    if not token:
        die("no token in /api/apikeys/token response (field name TODO-verify)")
    start = parse_time(a.since)
    end = datetime.now(timezone.utc)
    url = f"{base}/api/export/{urllib.parse.quote(a.pp)}/{urllib.parse.quote(a.collection)}"
    out = []
    window = start
    while window < end and len(out) < a.limit:     # data is exported in 24 h windows from starttime
        offset = 0
        while len(out) < a.limit:
            body = {"fields": [], "starttime": window.strftime("%Y-%m-%d %H:%M:%S"),
                    "offset": offset, "limit": min(2000, a.limit - len(out))}
            _, r = send("POST", url, {"Authorization": "Bearer " + token}, body)
            rows = r if isinstance(r, list) else next((r.get(k) for k in ("data", "records", "rows", "results")
                                                       if isinstance(r, dict) and isinstance(r.get(k), list)), [])
            out.extend(rows)
            if len(rows) < body["limit"]:
                break
            offset += len(rows)       # TODO-verify offset semantics (records vs pages)
        window += timedelta(hours=24)
    emit({"pp": a.pp, "collection": a.collection, "since": start.isoformat(), "count": len(out), "records": out[: a.limit]})


def main():
    p = argparse.ArgumentParser(description="Forcepoint DLP / ONE SSE read-first API helper (JSON output).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("incidents", help="DLP incidents by time window and filters (POST /dlp/rest/v1/incidents)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--type", default="INCIDENTS", choices=["INCIDENTS", "DISCOVERY"])
    s.add_argument("--sort-by", default="INSERT_DATE")
    for f in ("status", "severity", "action", "policies", "channel", "source", "destination",
              "assigned_to", "tag", "detected_by", "analyzed_by", "endpoint_type"):
        s.add_argument("--" + f.replace("_", "-"), dest=f)
    s.add_argument("--limit", type=int, default=5000)
    s.set_defaults(func=cmd_incidents)

    s = sub.add_parser("incident", help="DLP incidents by id list or event id list (max 1000)")
    s.add_argument("--ids")
    s.add_argument("--event-ids")
    s.add_argument("--type", default="INCIDENTS", choices=["INCIDENTS", "DISCOVERY"])
    s.set_defaults(func=cmd_incident_ids)

    for name, (path, keys) in POLICY_PATHS.items():
        s = sub.add_parser(name, help=f"GET {path}")
        for k in keys:
            s.add_argument("--" + k, dest=k, required=(k != "type"), default=("DLP" if k == "type" else None),
                           help="policy type, e.g. DLP or DISCOVERY (TODO-verify values)" if k == "type" else None)
        s.set_defaults(func=cmd_policy)

    s = sub.add_parser("update-incidents", help="R*: status/severity/assign/comment/tag/false-positive (dry run by default)")
    s.add_argument("--type", default="INCIDENTS", choices=["INCIDENTS", "DISCOVERY"])
    s.add_argument("--action", required=True, choices=UPDATE_ACTIONS + ("RELEASE",))
    s.add_argument("--value", help="STATUS: NEW|IN_PROCESS|CLOSE|FALSE_POSITIVE|ESCALATED|custom; SEVERITY: HIGH|MEDIUM|LOW; ...")
    s.add_argument("--comment")
    s.add_argument("--incident-keys", help="id[:partition_index],... (max 1000)")
    s.add_argument("--event-ids", help="event ids, comma-separated (max 1000)")
    s.add_argument("--scan-partitions", choices=["NONE", "ALL", "LAST_ACTIVE"])
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the --incident-keys / --event-ids value exactly")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("sse-logs", help="Forcepoint ONE SSE legacy log export (300 requests/day per type)")
    s.add_argument("--type", required=True, choices=["cloudsummary", "cloudaudit", "access", "admin", "swgweb",
                                                    "swgwebdlp", "healthproxy", "healthapi", "healthsystem", "ztna"])
    s.add_argument("--since", default="24h")
    s.add_argument("--cv", help="collector version (or FP_SSE_CV)")
    s.add_argument("--limit", type=int, default=5000)
    s.add_argument("--max-pages", type=int, default=10, help="protects the daily quota")
    s.set_defaults(func=cmd_sse_logs)

    s = sub.add_parser("insights", help="Forcepoint Insights export (POST /api/export/{PPCODE}/{COLLECTION})")
    s.add_argument("--pp", default="SSE", choices=["SSE", "DS"])
    s.add_argument("--collection", required=True,
                   help="SSE: Admin, DLP, CASBInline, CASBAPI, SWG, Health, ZTNA; DS: DLPIncidents, DLPIncidentsAll")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=5000)
    s.set_defaults(func=cmd_insights)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
