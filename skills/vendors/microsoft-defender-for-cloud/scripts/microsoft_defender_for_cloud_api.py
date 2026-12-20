#!/usr/bin/env python3
"""microsoft_defender_for_cloud_api.py - read-first CLI for Microsoft Defender for Cloud, Azure Resource Graph,
Activity Log and Log Analytics. Python 3 standard library only.

Tested status: NOT tested against a live tenant. Endpoints follow the official REST docs below.
Docs:
  Alerts       https://learn.microsoft.com/rest/api/defenderforcloud/alerts            (api-version 2022-01-01)
  Assessments  https://learn.microsoft.com/rest/api/defenderforcloud/assessments       (api-version 2020-01-01)
  Secure score https://learn.microsoft.com/rest/api/defenderforcloud/secure-scores     (api-version 2020-01-01)
  Resource Graph https://learn.microsoft.com/rest/api/azureresourcegraph/resourcegraph/resources/resources
  Activity Log https://learn.microsoft.com/rest/api/monitor/activity-logs/list
  Log Analytics https://learn.microsoft.com/rest/api/loganalytics/dataaccess/query/execute

Required roles (read): Security Reader + Reader on the subscriptions; Log Analytics Reader on the workspace.
Response (set-alert-state): Security Admin. Use a separate credential.

Auth (environment variables only):
  AZURE_ACCESS_TOKEN            optional pre-fetched ARM token (`az account get-access-token --query accessToken -o tsv`)
  AZURE_LA_ACCESS_TOKEN         optional pre-fetched Log Analytics token (`--resource https://api.loganalytics.io`)
  AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET   client-credentials flow if no token is given
  AZURE_SUBSCRIPTION_ID         default subscription
  AZURE_ARM_ENDPOINT            default https://management.azure.com (sovereign clouds: TODO-verify)
  AZURE_AUTHORITY               default https://login.microsoftonline.com

Output: JSON on stdout; errors on stderr; non-zero exit on failure.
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

ARM = os.environ.get("AZURE_ARM_ENDPOINT", "https://management.azure.com").rstrip("/")
AUTHORITY = os.environ.get("AZURE_AUTHORITY", "https://login.microsoftonline.com").rstrip("/")
LA = "https://api.loganalytics.io"
API_ALERTS = "2022-01-01"
API_ASSESS = "2020-01-01"
API_SCORE = "2020-01-01"
API_ARG = "2022-10-01"
API_ACTIVITY = "2015-04-01"
_TOKENS = {}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def get_token(resource):
    if resource in _TOKENS:
        return _TOKENS[resource]
    env_name = "AZURE_LA_ACCESS_TOKEN" if resource == LA else "AZURE_ACCESS_TOKEN"
    if os.environ.get(env_name):
        _TOKENS[resource] = os.environ[env_name]
        return _TOKENS[resource]
    tenant, cid, secret = (os.environ.get(k) for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"))
    if not (tenant and cid and secret):
        die(f"Set {env_name} or AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET")
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials", "client_id": cid, "client_secret": secret,
        "scope": resource + "/.default"}).encode()
    req = urllib.request.Request(f"{AUTHORITY}/{tenant}/oauth2/v2.0/token", data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            _TOKENS[resource] = json.load(r)["access_token"]
    except urllib.error.HTTPError as e:
        die(f"token request failed: HTTP {e.code}")
    return _TOKENS[resource]


def call(method, url, body=None, resource=ARM, retries=6):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + get_token(resource))
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503, 504) and attempt < retries - 1:
                wait = e.headers.get("Retry-After") or e.headers.get("x-ms-user-quota-resets-after")
                try:
                    delay = float(wait) if wait and ":" not in wait else 2 ** attempt
                except ValueError:
                    delay = 2 ** attempt
                time.sleep(min(delay, 60))
                continue
            detail = e.read().decode(errors="replace")[:500]
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("retries exhausted")


def paged(url, limit):
    out = []
    while url and len(out) < limit:
        page = call("GET", url)
        out.extend(page.get("value", []))
        url = page.get("nextLink")
    return out[:limit]


def since_to_dt(since):
    m = re.fullmatch(r"(\d+)([hd])", since)
    if not m:
        die("--since must look like 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    return datetime.now(timezone.utc) - (timedelta(hours=n) if unit == "h" else timedelta(days=n))


def sub(args):
    s = args.subscription or os.environ.get("AZURE_SUBSCRIPTION_ID")
    if not s:
        die("--subscription or AZURE_SUBSCRIPTION_ID required")
    return s


def cmd_alerts(a):
    items = paged(f"{ARM}/subscriptions/{sub(a)}/providers/Microsoft.Security/alerts?api-version={API_ALERTS}", 100000)
    cutoff = since_to_dt(a.since)
    res = []
    for it in items:
        p = it.get("properties", {})
        t = p.get("timeGeneratedUtc") or p.get("startTimeUtc") or ""
        try:  # API returns UTC, e.g. 2020-02-23T13:47:58.0000000Z; compare on the first 19 chars
            ts = datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
        if ts and ts < cutoff:
            continue
        if a.severity and p.get("severity", "").lower() != a.severity.lower():
            continue
        if a.status and p.get("status", "").lower() != a.status.lower():
            continue
        res.append(it)
    print(json.dumps(res[: a.limit], indent=2))


def cmd_alert(a):
    rid = a.id if a.id.startswith("/") else None
    if not rid:
        die("pass the full alert resource id (/subscriptions/.../providers/Microsoft.Security/locations/<loc>/alerts/<name>)")
    print(json.dumps(call("GET", f"{ARM}{rid}?api-version={API_ALERTS}"), indent=2))


def cmd_assessments(a):
    scope = a.scope or f"/subscriptions/{sub(a)}"
    items = paged(f"{ARM}{scope}/providers/Microsoft.Security/assessments?api-version={API_ASSESS}", 100000)
    if a.unhealthy:
        items = [i for i in items if i.get("properties", {}).get("status", {}).get("code") == "Unhealthy"]
    print(json.dumps(items[: a.limit], indent=2))


def cmd_score(a):
    print(json.dumps(paged(f"{ARM}/subscriptions/{sub(a)}/providers/Microsoft.Security/secureScores?api-version={API_SCORE}", 1000), indent=2))


def cmd_arg(a):
    body = {"query": a.query, "options": {"$top": min(a.limit, 1000), "resultFormat": "objectArray"}}
    if a.management_group:
        body["managementGroups"] = [a.management_group]
    else:
        body["subscriptions"] = [s for s in (a.subscription or os.environ.get("AZURE_SUBSCRIPTION_ID", "")).split(",") if s]
        if not body["subscriptions"]:
            die("--subscription (comma list) or --management-group required")
    rows = []
    url = f"{ARM}/providers/Microsoft.ResourceGraph/resources?api-version={API_ARG}"
    while len(rows) < a.limit:
        page = call("POST", url, body)
        rows.extend(page.get("data", []))
        tok = page.get("$skipToken")
        if not tok:
            break
        body["options"]["$skipToken"] = tok
    print(json.dumps(rows[: a.limit], indent=2))


def cmd_activity(a):
    start = since_to_dt(a.since).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = f"eventTimestamp ge '{start}'"
    if a.resource_group:
        flt += f" and resourceGroupName eq '{a.resource_group}'"
    if a.caller:
        flt += f" and caller eq '{a.caller}'"
    q = urllib.parse.urlencode({"api-version": API_ACTIVITY, "$filter": flt})
    print(json.dumps(paged(f"{ARM}/subscriptions/{sub(a)}/providers/Microsoft.Insights/eventtypes/management/values?{q}", a.limit), indent=2))


def cmd_kql(a):
    body = {"query": a.query}
    if a.timespan:
        body["timespan"] = a.timespan
    res = call("POST", f"{LA}/v1/workspaces/{a.workspace}/query", body, resource=LA)
    out = []
    for t in res.get("tables", []):
        cols = [c["name"] for c in t.get("columns", [])]
        out.extend(dict(zip(cols, r)) for r in t.get("rows", []))
    print(json.dumps(out[: a.limit], indent=2, default=str))


ALERT_ACTIONS = {"dismiss", "resolve", "activate", "inProgress"}


def cmd_set_alert_state(a):
    m = re.match(r"^(/subscriptions/[^/]+(?:/resourceGroups/[^/]+)?/providers/Microsoft\.Security/locations/[^/]+/alerts/[^/]+)$", a.id, re.I)
    if not m:
        die("--id must be the full alert resource id")
    url = f"{ARM}{a.id}/{a.state}?api-version={API_ALERTS}"
    plan = {"action": "siem.update_alert", "tier": "R*", "method": "POST", "url": url.split("?")[0], "state": a.state}
    if not a.execute or a.confirm != a.id.rsplit("/", 1)[-1]:
        plan["dry_run"] = True
        plan["hint"] = "add --execute --confirm <alert-name> to run"
        print(json.dumps(plan, indent=2))
        return
    call("POST", url, None)
    plan["executed"] = True
    print(json.dumps(plan, indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--subscription", help="subscription id (ARG accepts comma list)")
    s = p.add_subparsers(dest="cmd", required=True)

    x = s.add_parser("alerts", help="list MDC security alerts")
    x.add_argument("--since", default="24h"); x.add_argument("--limit", type=int, default=100)
    x.add_argument("--severity"); x.add_argument("--status")
    x.set_defaults(fn=cmd_alerts)

    x = s.add_parser("alert", help="get one alert by resource id"); x.add_argument("id"); x.set_defaults(fn=cmd_alert)

    x = s.add_parser("assessments", help="list assessments (recommendations per resource)")
    x.add_argument("--scope", help="/subscriptions/<id> or /providers/Microsoft.Management/managementGroups/<mg>")
    x.add_argument("--unhealthy", action="store_true"); x.add_argument("--limit", type=int, default=500)
    x.set_defaults(fn=cmd_assessments)

    x = s.add_parser("secure-score", help="secure score per initiative"); x.set_defaults(fn=cmd_score)

    x = s.add_parser("arg", help="Azure Resource Graph KQL query")
    x.add_argument("--query", required=True); x.add_argument("--management-group")
    x.add_argument("--limit", type=int, default=1000); x.set_defaults(fn=cmd_arg)

    x = s.add_parser("activity", help="Activity Log (control plane) events")
    x.add_argument("--since", default="24h"); x.add_argument("--resource-group"); x.add_argument("--caller")
    x.add_argument("--limit", type=int, default=500); x.set_defaults(fn=cmd_activity)

    x = s.add_parser("kql", help="Log Analytics workspace KQL query")
    x.add_argument("--workspace", required=True, help="workspace (customer) id GUID")
    x.add_argument("--query", required=True); x.add_argument("--timespan", default="P1D", help="ISO 8601 duration")
    x.add_argument("--limit", type=int, default=1000); x.set_defaults(fn=cmd_kql)

    x = s.add_parser("set-alert-state", help="R*: change alert status (dry-run unless --execute --confirm)")
    x.add_argument("--id", required=True); x.add_argument("--state", required=True, choices=sorted(ALERT_ACTIONS))
    x.add_argument("--execute", action="store_true"); x.add_argument("--confirm", help="alert name (last id segment)")
    x.set_defaults(fn=cmd_set_alert_state)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
