#!/usr/bin/env python3
"""splunk_api.py - read-first CLI for Splunk Enterprise / Cloud, Enterprise Security (ES) and Splunk SOAR.

Status: NOT tested against a live deployment. Endpoints follow the official docs:
  - Splunk REST search endpoints: https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch
  - ES notable_update (7.x; "findings" in ES 8): https://help.splunk.com/en/splunk-enterprise-security-7/api-reference/7.3/notable-event-endpoints/notable-event-api-reference
  - SOAR REST: https://help.splunk.com/en/splunk-soar/soar-cloud/rest-api-reference
Standard library only (Python 3.8+). JSON to stdout, errors to stderr, non-zero exit on failure.

Environment:
  SPLUNK_URL         management URL, e.g. https://splunk.example.com:8089 (Splunk Cloud: https://<stack>.splunkcloud.com:8089,
                     REST access must be allow-listed for your IP)
  SPLUNK_TOKEN       Splunk authentication token (sent as "Authorization: Bearer <token>"); not the MCP encrypted token
  SPLUNK_VERIFY_TLS  "0" to disable TLS verification (lab only). Default verifies.
  SOAR_URL           e.g. https://soar.example.com            (SOAR subcommands only)
  SOAR_TOKEN         SOAR automation-user token (sent as "ph-auth-token" header)
Required permissions: a read-only Splunk role with search on the needed indexes (and rest_properties_get);
  ES notable updates need edit_notable_events (ess_analyst). SOAR reads need an automation user with view
  permissions; playbook runs need execute permission.
Write subcommands only print the planned request unless given --execute AND --confirm "<target>".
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
PAGE = 1000


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name, required=True):
    val = os.environ.get(name)
    if required and not val:
        die(f"missing environment variable {name}")
    return val


def ssl_ctx():
    if os.environ.get("SPLUNK_VERIFY_TLS", "1") == "0":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return None


def http(method, url, headers, form=None, body=None):
    data = None
    headers = dict(headers)
    if form is not None:
        data = urllib.parse.urlencode(form, doseq=True).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120, context=ssl_ctx()) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES:
                wait = e.headers.get("Retry-After")
                delay = int(wait) if wait and wait.isdigit() else 2 ** (attempt + 1)
                print(f"HTTP {e.code}, retrying in {delay}s", file=sys.stderr)
                time.sleep(min(delay, 120))
                continue
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {e.read().decode(errors='replace')[:2000]}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("retries exhausted")


# ---------------- Splunk platform ----------------
def sp(method, path, params=None, form=None):
    params = dict(params or {})
    params["output_mode"] = "json"
    url = f"{env('SPLUNK_URL').rstrip('/')}{path}?{urllib.parse.urlencode(params)}"
    return http(method, url, {"Authorization": f"Bearer {env('SPLUNK_TOKEN')}"}, form=form)


def run_search(spl, earliest, latest, limit, timeout=600):
    q = spl.strip()
    if not (q.startswith("|") or q.lower().startswith("search ")):
        q = "search " + q
    job = sp("POST", "/services/search/jobs", form={
        "search": q, "earliest_time": earliest, "latest_time": latest, "output_mode": "json"})
    sid = job.get("sid") or die(f"no sid returned: {job}")
    start = time.time()
    while True:
        st = sp("GET", f"/services/search/v2/jobs/{sid}")
        content = st["entry"][0]["content"]
        if content.get("dispatchState") == "FAILED":
            die(f"search failed: {content.get('messages')}")
        if content.get("isDone"):
            break
        if time.time() - start > timeout:
            sp("POST", f"/services/search/v2/jobs/{sid}/control", form={"action": "cancel"})
            die(f"search timed out after {timeout}s (sid {sid}, cancelled)")
        time.sleep(2)
    results, offset = [], 0
    while len(results) < limit:
        page = sp("GET", f"/services/search/v2/jobs/{sid}/results",
                  {"count": min(PAGE, limit - len(results)), "offset": offset})
        rows = page.get("results", [])
        if not rows:
            break
        results.extend(rows)
        offset += len(rows)
    return {"sid": sid, "search": q, "earliest": earliest, "latest": latest,
            "result_count": content.get("resultCount"), "returned": len(results),
            "messages": [m for m in content.get("messages", []) if m.get("type") in ("ERROR", "WARN")],
            "results": results}


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gated(a, target, plan):
    if not a.execute or a.confirm != target:
        out({"dry_run": True, "would_execute": plan,
             "hint": f'rerun with --execute --confirm "{target}" after human approval'})
        return False
    return True


def cmd_search(a):
    out(run_search(a.spl, a.earliest, a.latest, a.limit))


def cmd_whoami(a):
    out(sp("GET", "/services/authentication/current-context")["entry"][0]["content"])


def cmd_indexes(a):
    ents = sp("GET", "/services/data/indexes", {"count": 0})["entry"]
    out([{"name": e["name"], "totalEventCount": e["content"].get("totalEventCount"),
          "currentDBSizeMB": e["content"].get("currentDBSizeMB"),
          "maxTime": e["content"].get("maxTime"), "minTime": e["content"].get("minTime")} for e in ents])


def cmd_saved_searches(a):
    params = {"count": 0}
    if a.filter:
        params["search"] = a.filter
    ents = sp("GET", "/servicesNS/-/-/saved/searches", params)["entry"]
    out([{"name": e["name"], "app": e.get("acl", {}).get("app"),
          "disabled": e["content"].get("disabled"), "cron": e["content"].get("cron_schedule"),
          "search": e["content"].get("search") if a.full else None} for e in ents])


def cmd_fired_alerts(a):
    out([{"name": e["name"], "triggered_alert_count": e["content"].get("triggered_alert_count")}
         for e in sp("GET", "/services/alerts/fired_alerts", {"count": 0})["entry"]])


def cmd_notables(a):
    spl = (f'search `notable` | search status_label="{a.status}" ' if a.status else "search `notable` ")
    spl += ("| table _time event_id rule_name rule_id urgency status_label owner security_domain src dest user "
            "risk_object risk_score | sort - _time")
    out(run_search(spl, f"-{a.since}", "now", a.limit))


def cmd_risk(a):
    spl = (f'search index=risk risk_object="{a.object}" | stats sum(risk_score) as total_risk count '
           "values(source) as sources values(annotations.mitre_attack.mitre_technique_id) as techniques "
           "min(_time) as first max(_time) as last by risk_object risk_object_type")
    out(run_search(spl, f"-{a.since}", "now", 100))


def cmd_update_notable(a):
    form = {"ruleUIDs": a.event_id}
    for k, v in (("status", a.status), ("urgency", a.urgency), ("newOwner", a.owner), ("comment", a.comment)):
        if v:
            form[k] = v
    if len(form) == 1:
        die("give at least one of --status --urgency --owner --comment")
    plan = {"method": "POST", "path": "/services/notable_update", "tier": "R*", "form": form}
    if gated(a, a.event_id[0] if len(a.event_id) == 1 else ",".join(a.event_id), plan):
        out(sp("POST", "/services/notable_update", form=form))


# ---------------- Splunk SOAR ----------------
def soar(method, path, params=None, body=None):
    url = f"{env('SOAR_URL').rstrip('/')}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    return http(method, url, {"ph-auth-token": env("SOAR_TOKEN")}, body=body)


def soar_list(path, params, limit):
    out_rows, page = [], 0
    while len(out_rows) < limit:
        p = dict(params, page=page, page_size=min(200, limit))
        res = soar("GET", path, p)
        rows = res.get("data", [])
        out_rows.extend(rows)
        if not rows or page + 1 >= res.get("num_pages", 1):
            break
        page += 1
    return out_rows[:limit]


def cmd_soar_containers(a):
    params = {"sort": "create_time", "order": "desc"}
    if a.status:
        params["_filter_status"] = json.dumps(a.status)
    if a.severity:
        params["_filter_severity"] = json.dumps(a.severity)
    out(soar_list("/rest/container", params, a.limit))


def cmd_soar_container(a):
    out(soar("GET", f"/rest/container/{a.id}"))


def cmd_soar_artifacts(a):
    out(soar_list("/rest/artifact", {"_filter_container": a.container_id}, a.limit))


def cmd_soar_run_playbook(a):
    body = {"container_id": a.container_id, "playbook_id": a.playbook, "scope": a.scope, "run": True}
    plan = {"method": "POST", "path": "/rest/playbook_run", "tier": "C (depends on playbook)", "body": body}
    if gated(a, str(a.container_id), plan):
        out(soar("POST", "/rest/playbook_run", body=body))


def main():
    p = argparse.ArgumentParser(description="Splunk / ES / SOAR read-first CLI (see module docstring).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="Run SPL (search job, paginated results)")
    s.add_argument("spl")
    s.add_argument("--earliest", default="-24h")
    s.add_argument("--latest", default="now")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_search)

    sub.add_parser("whoami", help="Current user, roles, capabilities").set_defaults(fn=cmd_whoami)
    sub.add_parser("indexes", help="List indexes").set_defaults(fn=cmd_indexes)

    s = sub.add_parser("saved-searches", help="List saved searches / correlation searches")
    s.add_argument("--filter", help='REST search filter, e.g. "action.correlationsearch.enabled=1"')
    s.add_argument("--full", action="store_true", help="include SPL")
    s.set_defaults(fn=cmd_saved_searches)

    sub.add_parser("fired-alerts", help="Triggered alerts summary").set_defaults(fn=cmd_fired_alerts)

    s = sub.add_parser("notables", help="ES notables / findings via `notable` macro")
    s.add_argument("--since", default="24h", help="relative, e.g. 24h, 7d")
    s.add_argument("--status", help='status label, e.g. "New"')
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_notables)

    s = sub.add_parser("risk", help="ES risk events for a risk object")
    s.add_argument("object")
    s.add_argument("--since", default="7d")
    s.set_defaults(fn=cmd_risk)

    def gate(sp_):
        sp_.add_argument("--execute", action="store_true")
        sp_.add_argument("--confirm", help="must equal the target id")

    s = sub.add_parser("update-notable", help="[R*] ES notable status/urgency/owner/comment")
    s.add_argument("event_id", nargs="+", help="notable event_id(s) (ruleUIDs)")
    s.add_argument("--status", help="status id from reviewstatuses.conf, e.g. 2 (In Progress), 5 (Closed)")
    s.add_argument("--urgency", choices=["informational", "low", "medium", "high", "critical"])
    s.add_argument("--owner")
    s.add_argument("--comment")
    gate(s)
    s.set_defaults(fn=cmd_update_notable)

    s = sub.add_parser("soar-containers", help="List SOAR containers")
    s.add_argument("--status", help="new | open | closed")
    s.add_argument("--severity", help="low | medium | high")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_soar_containers)

    s = sub.add_parser("soar-container", help="Get a SOAR container")
    s.add_argument("id", type=int)
    s.set_defaults(fn=cmd_soar_container)

    s = sub.add_parser("soar-artifacts", help="Artifacts of a SOAR container")
    s.add_argument("container_id", type=int)
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_soar_artifacts)

    s = sub.add_parser("soar-run-playbook", help="[C] run a SOAR playbook on a container")
    s.add_argument("container_id", type=int)
    s.add_argument("--playbook", required=True, help='"repo/name" or id')
    s.add_argument("--scope", default="new", help="all | new")
    gate(s)
    s.set_defaults(fn=cmd_soar_run_playbook)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
