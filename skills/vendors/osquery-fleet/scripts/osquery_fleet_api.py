#!/usr/bin/env python3
"""osquery_fleet_api.py: read-mostly Fleet (fleetdm) REST API helper for AI agents.

Status: NOT TESTED against a live Fleet server. Review before use.
Docs:   https://fleetdm.com/docs/rest-api/rest-api
        (source: https://github.com/fleetdm/fleet/blob/main/docs/API/rest-api.md)

Environment
  FLEET_URL        e.g. https://fleet.example.com (no trailing slash)
  FLEET_API_TOKEN  API-only user token (Authorization: Bearer). Read: observer (observer_plus for `live`).
  FLEET_RESPONSE_TOKEN  optional separate maintainer token used ONLY by gated actions (lock/unlock/script).
  FLEET_CA_FILE    optional CA bundle path for self-signed servers.

Required roles
  hosts/host/software/vulns/policies/activities/script-result: observer
  live (ad-hoc osquery SQL on a host): observer_plus
  lock/unlock/run-script (tier C): maintainer, Fleet Premium for lock/unlock

Safety
  Read-only by default. lock/unlock/run-script print the request they would send unless BOTH --execute and
  --confirm <host_id> are given. Wipe and delete are intentionally not implemented (tier D).
  Pagination: page/per_page (pages from 0) until a short page or meta.has_next_results is false.
  HTTP 429: waits for the retry-after header (bounded), then retries.
  API naming drift: Fleet 5 docs use fleets/fleet_id, /reports and /policies; Fleet 4.x uses
  teams|fleets, /queries and /global/policies. The script falls back where noted.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def base_url():
    url = os.environ.get("FLEET_URL", "").rstrip("/")
    if not url.startswith("https://") and not url.startswith("http://localhost"):
        die("FLEET_URL must be set and use https://", 2)
    return url


def token(response=False):
    name = "FLEET_RESPONSE_TOKEN" if response and os.environ.get("FLEET_RESPONSE_TOKEN") else "FLEET_API_TOKEN"
    tok = os.environ.get(name)
    if not tok:
        die("%s is not set" % name, 2)
    return tok


def ssl_ctx():
    ca = os.environ.get("FLEET_CA_FILE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


class HTTPError(Exception):
    def __init__(self, status, body):
        super().__init__("HTTP %s" % status)
        self.status = status
        self.body = body


def request(method, path, params=None, body=None, response=False, timeout=60):
    url = base_url() + path
    if params:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        if clean:
            url += "?" + urllib.parse.urlencode(clean)
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + token(response))
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx()) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            payload = e.read().decode("utf-8", "replace")[:2000]
            if e.code == 429 and attempt < MAX_RETRIES - 1:
                wait = e.headers.get("retry-after") or str(2 ** attempt)
                try:
                    wait_s = min(int(float(wait)), 120)
                except ValueError:
                    wait_s = 2 ** attempt
                print(json.dumps({"warning": "429 rate limited, sleeping %ss" % wait_s}), file=sys.stderr)
                time.sleep(wait_s)
                continue
            if e.code >= 500 and attempt < MAX_RETRIES - 1:
                time.sleep(2 ** attempt)
                continue
            raise HTTPError(e.code, payload)
        except urllib.error.URLError as e:
            if attempt < MAX_RETRIES - 1:
                time.sleep(2 ** attempt)
                continue
            die("connection error: %s" % e.reason)
    die("retries exhausted")


def call(method, path, **kw):
    try:
        return request(method, path, **kw)
    except HTTPError as e:
        die("%s %s -> HTTP %s: %s" % (method, path, e.status, e.body))


def paginate(path, key, params, limit, per_page=50):
    out, page = [], 0
    per_page = max(1, min(per_page, limit))
    while len(out) < limit:
        q = dict(params or {}, page=page, per_page=per_page)
        data = call("GET", path, params=q)
        items = data.get(key) or []
        out.extend(items)
        meta = data.get("meta") or {}
        if len(items) < per_page or meta.get("has_next_results") is False:
            break
        page += 1
    return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def quote_id(value):
    return urllib.parse.quote(str(value), safe="")


def fleet_scope(a):
    """fleet_id (Fleet 5) and team_id (Fleet 4.x) are both sent; servers ignore the unknown one."""
    if getattr(a, "fleet_id", None) is None:
        return {}
    return {"fleet_id": a.fleet_id, "team_id": a.fleet_id}


# ---------------- read ----------------
def cmd_hosts(a):
    params = {"query": a.query, "status": a.status, "vulnerability": a.cve, "policy_id": a.policy_id,
              "policy_response": a.policy_response, "software_version_id": a.software_version_id,
              "order_key": "hostname", "disable_failing_policies": "true"}
    params.update(fleet_scope(a))
    emit({"hosts": paginate("/api/v1/fleet/hosts", "hosts", params, a.limit)})


def cmd_host(a):
    ident = quote_id(a.host)
    params = {"exclude_software": "false" if a.software else "true"}
    try:
        data = request("GET", "/api/v1/fleet/hosts/%s" % ident, params=params)
    except HTTPError as e:
        if e.status != 404 or str(a.host).isdigit():
            die("GET host -> HTTP %s: %s" % (e.status, e.body))
        # Fleet 4.x: identifier lookup has its own path
        data = call("GET", "/api/v1/fleet/hosts/identifier/%s" % ident, params=params)
    emit(data)


def cmd_host_software(a):
    emit({"software": paginate("/api/v1/fleet/hosts/%s/software" % quote_id(a.host_id), "software",
                               {"vulnerable": "true" if a.vulnerable else None}, a.limit)})


def cmd_live(a):
    """Ad-hoc osquery SQL on ONE host. Runs on the endpoint (read-only SQL). Needs observer_plus."""
    sql = a.sql.strip()
    if not sql.lower().startswith(("select", "with")):
        die("only SELECT/WITH statements are allowed", 2)
    data = call("POST", "/api/v1/fleet/hosts/%s/query" % quote_id(a.host_id), body={"query": sql}, timeout=90)
    if data.get("rows") is None:
        data["_note"] = "rows is null: host offline or query timed out (FLEET_LIVE_QUERY_REST_PERIOD). This is a data gap, not a negative result."
    emit(data)


def cmd_vulns(a):
    params = {"query": a.cve, "exploit": "true" if a.kev else None, "order_key": "cvss_score",
              "order_direction": "desc"}
    params.update(fleet_scope(a))
    emit({"vulnerabilities": paginate("/api/v1/fleet/vulnerabilities", "vulnerabilities", params, a.limit)})


def cmd_cve(a):
    emit(call("GET", "/api/v1/fleet/vulnerabilities/%s" % quote_id(a.cve.lower())))


def cmd_software(a):
    params = {"query": a.query, "vulnerable": "true" if a.vulnerable else None}
    params.update(fleet_scope(a))
    emit({"software": paginate("/api/v1/fleet/software/versions", "software", params, a.limit)})


def cmd_policies(a):
    params = fleet_scope(a)
    try:
        data = request("GET", "/api/v1/fleet/policies", params=params)
    except HTTPError as e:
        if e.status not in (404, 405):
            die("GET policies -> HTTP %s: %s" % (e.status, e.body))
        path = "/api/v1/fleet/fleets/%s/policies" % a.fleet_id if a.fleet_id is not None else "/api/v1/fleet/global/policies"
        data = call("GET", path)
    emit(data)


def cmd_activities(a):
    params = {"order_key": "created_at", "order_direction": "desc", "activity_type": a.type,
              "start_created_at": a.since, "query": a.actor}
    emit({"activities": paginate("/api/v1/fleet/activities", "activities", params, a.limit)})


def cmd_host_activities(a):
    emit({"activities": paginate("/api/v1/fleet/hosts/%s/activities" % quote_id(a.host_id), "activities", {}, a.limit)})


def cmd_script_result(a):
    emit(call("GET", "/api/v1/fleet/scripts/results/%s" % quote_id(a.execution_id)))


def cmd_version(a):
    emit(call("GET", "/api/v1/fleet/version"))


# ---------------- gated (tier C) ----------------
def gated(a, method, path, body, tier, action):
    plan = {"action": action, "tier": tier, "method": method, "path": path, "body": body, "host_id": a.host_id}
    if not (a.execute and str(a.confirm) == str(a.host_id)):
        plan["status"] = "dry-run: pass --execute --confirm %s to run (requires human approval)" % a.host_id
        emit(plan)
        return
    plan["status"] = "executed"
    plan["response"] = call(method, path, body=body, response=True)
    plan["verify"] = "GET /api/v1/fleet/hosts/%s (mdm.device_status / pending_action) or scripts/results/<execution_id>" % a.host_id
    emit(plan)


def cmd_lock(a):
    gated(a, "POST", "/api/v1/fleet/hosts/%s/lock" % quote_id(a.host_id), None, "C", "lock host")


def cmd_unlock(a):
    gated(a, "POST", "/api/v1/fleet/hosts/%s/unlock" % quote_id(a.host_id), None, "C", "unlock host (rollback of lock)")


def cmd_run_script(a):
    if not a.script_id:
        die("only saved, reviewed scripts are allowed: pass --script-id", 2)
    body = {"host_id": int(a.host_id), "script_id": int(a.script_id)}
    gated(a, "POST", "/api/v1/fleet/scripts/run", body, "C", "run saved script %s" % a.script_id)


def main():
    p = argparse.ArgumentParser(description="Fleet (osquery) read-mostly API helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("hosts", help="list/search hosts")
    s.add_argument("--query", help="hostname, serial, UUID, IPv4 or end-user email")
    s.add_argument("--status", choices=["new", "online", "offline", "mia", "missing", "enrolled"])
    s.add_argument("--cve", help="hosts affected by CVE-YYYY-NNNN")
    s.add_argument("--policy-id", type=int)
    s.add_argument("--policy-response", choices=["passing", "failing"])
    s.add_argument("--software-version-id", type=int)
    s.add_argument("--fleet-id", type=int)
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(f=cmd_hosts)

    s = sub.add_parser("host", help="host details by id, serial, UUID or hostname")
    s.add_argument("host")
    s.add_argument("--software", action="store_true", help="include installed software")
    s.set_defaults(f=cmd_host)

    s = sub.add_parser("host-software", help="software on a host")
    s.add_argument("host_id")
    s.add_argument("--vulnerable", action="store_true")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(f=cmd_host_software)

    s = sub.add_parser("live", help="ad-hoc osquery SELECT on one host (observer_plus)")
    s.add_argument("host_id")
    s.add_argument("sql")
    s.set_defaults(f=cmd_live)

    s = sub.add_parser("vulns", help="list vulnerabilities (CVE)")
    s.add_argument("--cve", help="search CVE text")
    s.add_argument("--kev", action="store_true", help="only CISA KEV (Premium)")
    s.add_argument("--fleet-id", type=int)
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(f=cmd_vulns)

    s = sub.add_parser("cve", help="one CVE with affected software/hosts counts")
    s.add_argument("cve")
    s.set_defaults(f=cmd_cve)

    s = sub.add_parser("software", help="software versions inventory")
    s.add_argument("--query")
    s.add_argument("--vulnerable", action="store_true")
    s.add_argument("--fleet-id", type=int)
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(f=cmd_software)

    s = sub.add_parser("policies", help="policies with pass/fail counts")
    s.add_argument("--fleet-id", type=int)
    s.set_defaults(f=cmd_policies)

    s = sub.add_parser("activities", help="global audit log")
    s.add_argument("--type", help="activity type, e.g. ran_script, locked_host")
    s.add_argument("--since", help="ISO timestamp, e.g. 2026-12-01T00:00:00Z")
    s.add_argument("--actor", help="actor name or email")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(f=cmd_activities)

    s = sub.add_parser("host-activities", help="past activities on a host")
    s.add_argument("host_id")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(f=cmd_host_activities)

    s = sub.add_parser("script-result", help="result of a script execution")
    s.add_argument("execution_id")
    s.set_defaults(f=cmd_script_result)

    s = sub.add_parser("version", help="Fleet server version")
    s.set_defaults(f=cmd_version)

    for name, fn, hlp in (("lock", cmd_lock, "lock host (tier C, gated)"),
                          ("unlock", cmd_unlock, "unlock host (tier C, gated)"),
                          ("run-script", cmd_run_script, "run a saved script (tier C, gated)")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("host_id")
        if name == "run-script":
            s.add_argument("--script-id", type=int, required=True)
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default="")
        s.set_defaults(f=fn)

    a = p.parse_args()
    if hasattr(a, "limit") and not (0 < a.limit <= 10000):
        die("--limit must be between 1 and 10000", 2)
    a.f(a)


if __name__ == "__main__":
    main()
