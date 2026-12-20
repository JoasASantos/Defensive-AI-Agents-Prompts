#!/usr/bin/env python3
"""microsoft_purview_api.py - read-first helper for Microsoft Purview data (DLP alerts, audit, eDiscovery).

Status: NOT tested against a live tenant. Endpoints confirmed in Microsoft Learn (checked 2026-12):
  Graph alerts_v2       https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2
  Graph alert update    https://learn.microsoft.com/en-us/graph/api/security-alert-update
  Graph audit queries   https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries
  Graph eDiscovery      https://learn.microsoft.com/en-us/graph/api/resources/security-ediscoverycase
  Graph purgeData       https://learn.microsoft.com/en-us/graph/api/security-ediscoverysearch-purgedata
  Management Activity   https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference

Environment (client credentials, Entra app registration):
  PURVIEW_TENANT_ID                     tenant GUID (required)
  PURVIEW_CLIENT_ID / PURVIEW_CLIENT_SECRET            read app
  PURVIEW_RESPONSE_CLIENT_ID / PURVIEW_RESPONSE_CLIENT_SECRET   separate app for update-alert / purge
  PURVIEW_ACCESS_TOKEN                  optional pre-obtained Graph bearer token (skips client credentials)
  PURVIEW_CLOUD                         global (default) | usgov (GCC High, L4) | dod (L5)

Graph application permissions:
  read:     SecurityAlert.Read.All, AuditLogsQuery.Read.All (or per-workload AuditLogsQuery-*.Read.All),
            eDiscovery.Read.All
  triage:   SecurityAlert.ReadWrite.All                (update-alert, R*)
  tier D:   eDiscovery.ReadWrite.All + Search And Purge role (purge)
Office 365 Management API: ActivityFeed.Read (+ ActivityFeed.ReadDlp for DLP.All with sensitive data).

State-changing subcommands (update-alert, purge) print a dry run unless --execute AND --confirm <target id>.
Standard library only. JSON on stdout, errors on stderr, non-zero exit on failure.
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

UA = "defensive-ai-agents-purview/1.0"
CLOUDS = {
    "global": ("https://login.microsoftonline.com", "https://graph.microsoft.com", "https://manage.office.com"),
    "usgov": ("https://login.microsoftonline.us", "https://graph.microsoft.us", "https://manage.office365.us"),
    "dod": ("https://login.microsoftonline.us", "https://dod-graph.microsoft.us", "https://manage.protection.apps.mil"),
}
_TOKENS = {}


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def iso(value):
    """'24h', '7d', '30m' or ISO 8601 -> ISO 8601 UTC."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, u = int(m.group(1)), m.group(2)
        d = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[u]
        return (datetime.now(timezone.utc) - d).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value


def cloud():
    name = os.environ.get("PURVIEW_CLOUD", "global")
    if name not in CLOUDS:
        die(f"PURVIEW_CLOUD must be one of {sorted(CLOUDS)}")
    return CLOUDS[name]


def token(resource, response=False):
    key = (resource, response)
    if key in _TOKENS:
        return _TOKENS[key]
    if not response and resource == cloud()[1] and os.environ.get("PURVIEW_ACCESS_TOKEN"):
        return os.environ["PURVIEW_ACCESS_TOKEN"]
    prefix = "PURVIEW_RESPONSE_" if response else "PURVIEW_"
    tenant = os.environ.get("PURVIEW_TENANT_ID")
    cid, secret = os.environ.get(prefix + "CLIENT_ID"), os.environ.get(prefix + "CLIENT_SECRET")
    if not (tenant and cid and secret):
        die(f"set PURVIEW_TENANT_ID, {prefix}CLIENT_ID and {prefix}CLIENT_SECRET")
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid,
                                   "client_secret": secret, "scope": resource + "/.default"}).encode()
    req = urllib.request.Request(f"{cloud()[0]}/{tenant}/oauth2/v2.0/token", data=data, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA})
    body, _ = send(req)
    if not body or "access_token" not in body:
        die("token request returned no access_token")
    _TOKENS[key] = body["access_token"]
    return _TOKENS[key]


def send(req, retries=6):
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                raw = r.read()
                return (json.loads(raw) if raw else None), r.headers
        except urllib.error.HTTPError as e:
            if e.code in (429, 503, 504) and attempt < retries:
                ra = e.headers.get("Retry-After", "")
                wait = int(ra) if ra.isdigit() else 2 ** attempt
                print(f"HTTP {e.code}, retrying in {min(wait, 120)}s", file=sys.stderr)
                time.sleep(min(wait, 120))
                continue
            detail = e.read().decode("utf-8", "replace")[:600]
            die(f"HTTP {e.code} {req.get_method()} {req.full_url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def call(method, url, body=None, resource=None, response=False):
    resource = resource or cloud()[1]
    headers = {"Authorization": "Bearer " + token(resource, response), "Accept": "application/json",
               "User-Agent": UA}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    return send(urllib.request.Request(url, data=data, method=method, headers=headers))


def graph(path):
    return cloud()[1] + "/v1.0" + path


def paged(url, limit):
    """Follow @odata.nextLink."""
    out = []
    while url and len(out) < limit:
        data, _ = call("GET", url)
        out.extend((data or {}).get("value", []))
        url = (data or {}).get("@odata.nextLink")
    return out[:limit]


def q(v):
    return urllib.parse.quote(v, safe="")


# ---------- subcommands ----------

def cmd_alerts(a, service_source=None):
    flt = [f"createdDateTime ge {iso(a.since)}"]
    src = service_source or a.service_source
    if src:
        flt.append(f"serviceSource eq '{src}'")
    if a.status:
        flt.append(f"status eq '{a.status}'")
    params = {"$filter": " and ".join(flt), "$top": min(a.limit, 2000)}
    items = paged(graph("/security/alerts_v2") + "?" + urllib.parse.urlencode(params), a.limit)
    if getattr(a, "product", None):
        items = [i for i in items if a.product.lower() in (i.get("productName") or "").lower()]
    emit(items)


def cmd_audit_search(a):
    body = {"@odata.type": "#microsoft.graph.security.auditLogQuery",
            "displayName": a.name or f"soc-agent {datetime.now(timezone.utc).isoformat()}",
            "filterStartDateTime": iso(a.since),
            "filterEndDateTime": iso(a.until) if a.until else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    for arg, field in (("operation", "operationFilters"), ("user", "userPrincipalNameFilters"),
                       ("ip", "ipAddressFilters"), ("object_id", "objectIdFilters"),
                       ("record_type", "recordTypeFilters")):
        val = getattr(a, arg)
        if val:
            body[field] = [x.strip() for x in val.split(",") if x.strip()]
    if a.keyword:
        body["keywordFilter"] = a.keyword
    if a.service:
        body["serviceFilter"] = a.service
    created, _ = call("POST", graph("/security/auditLog/queries"), body)
    qid = created["id"]
    print(f"audit query {qid} submitted", file=sys.stderr)
    if a.no_wait:
        emit(created)
        return
    deadline = time.time() + a.timeout
    status = created.get("status")
    while status not in ("succeeded", "failed", "cancelled"):
        if time.time() > deadline:
            die(f"query {qid} still '{status}' after {a.timeout}s; re-run: audit-records {qid}", 2)
        time.sleep(15)
        status = (call("GET", graph(f"/security/auditLog/queries/{q(qid)}"))[0] or {}).get("status")
        print(f"status: {status}", file=sys.stderr)
    if status != "succeeded":
        die(f"query {qid} ended with status {status}")
    emit({"query_id": qid, "filters": body,
          "records": paged(graph(f"/security/auditLog/queries/{q(qid)}/records"), a.limit)})


def cmd_activity(a):
    """List content blobs per <=24h window (API limit), follow NextPageUri, then fetch each contentUri."""
    tenant = os.environ.get("PURVIEW_TENANT_ID") or die("set PURVIEW_TENANT_ID")
    root = cloud()[2]
    fmt = "%Y-%m-%dT%H:%M:%S"
    start = datetime.strptime(iso(a.since).rstrip("Z")[:19], fmt)
    end = datetime.strptime(iso(a.until).rstrip("Z")[:19], fmt) if a.until else datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    events = []
    while start < end and len(events) < a.limit:
        stop = min(start + timedelta(hours=24), end)
        params = {"contentType": a.content_type, "startTime": start.strftime(fmt), "endTime": stop.strftime(fmt),
                  "PublisherIdentifier": tenant}
        url = f"{root}/api/v1.0/{tenant}/activity/feed/subscriptions/content?" + urllib.parse.urlencode(params)
        while url and len(events) < a.limit:
            blobs, headers = call("GET", url, resource=root)
            for blob in blobs or []:
                if len(events) >= a.limit:
                    break
                data, _ = call("GET", blob["contentUri"], resource=root)
                events.extend(data or [])
            url = headers.get("NextPageUri")
        start = stop
    emit(events[:a.limit])


def gated(a, action, target, method, url, body, tier):
    plan = {"action": action, "tier": tier, "method": method, "url": url, "body": body, "target": target}
    if not a.execute or a.confirm != target:
        plan.update(dry_run=True, note=f"Not executed. Re-run with --execute --confirm {target} after recorded human approval.")
        emit(plan)
        return
    data, headers = call(method, url, body, response=True)
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(), result=data or "accepted",
                operation_location=headers.get("Location"))
    emit(plan)


def main():
    p = argparse.ArgumentParser(description="Microsoft Purview read-first API helper (JSON output).")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, helptext in (("alerts", "Graph security alerts_v2"), ("dlp-alerts", "DLP alerts (serviceSource dataLossPrevention)")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--since", default="7d")
        s.add_argument("--status", choices=["new", "inProgress", "resolved"])
        s.add_argument("--limit", type=int, default=500)
        if name == "alerts":
            s.add_argument("--service-source", help="e.g. dataLossPrevention, microsoftDefenderForCloudApps")
            s.add_argument("--product", help="client-side substring match on productName (e.g. 'Insider Risk')")
    s = sub.add_parser("alert", help="one alert with evidence")
    s.add_argument("alert_id")

    s = sub.add_parser("audit-search", help="Purview Audit search (async Graph auditLog query)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--operation", help="comma list, e.g. MailItemsAccessed,New-InboxRule")
    s.add_argument("--user", help="comma list of UPNs")
    s.add_argument("--ip", help="comma list of IPs")
    s.add_argument("--object-id", help="comma list (file URL / object name)")
    s.add_argument("--record-type", help="comma list, e.g. complianceDLPExchange,dlpEndpoint")
    s.add_argument("--keyword")
    s.add_argument("--service", help="workload, e.g. Exchange, SharePoint")
    s.add_argument("--name", help="display name for the saved query")
    s.add_argument("--limit", type=int, default=5000)
    s.add_argument("--timeout", type=int, default=1800, help="seconds to wait for the query")
    s.add_argument("--no-wait", action="store_true")
    s = sub.add_parser("audit-records", help="records of an existing audit query")
    s.add_argument("query_id")
    s.add_argument("--limit", type=int, default=5000)
    sub.add_parser("audit-queries", help="list saved audit queries")

    s = sub.add_parser("activity", help="Office 365 Management Activity API content (subscription must exist)")
    s.add_argument("--content-type", default="DLP.All",
                   choices=["DLP.All", "Audit.Exchange", "Audit.SharePoint", "Audit.AzureActiveDirectory", "Audit.General"])
    s.add_argument("--since", default="24h", help="max 7 days back; window max 24h")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=5000)

    sub.add_parser("ediscovery-cases", help="list eDiscovery cases")
    s = sub.add_parser("ediscovery-searches", help="searches in a case")
    s.add_argument("case_id")

    s = sub.add_parser("update-alert", help="R*: set status/classification/determination/assignee, add comment")
    s.add_argument("alert_id")
    s.add_argument("--status", choices=["new", "inProgress", "resolved"])
    s.add_argument("--classification", choices=["unknown", "falsePositive", "truePositive", "informationalExpectedActivity"])
    s.add_argument("--determination")
    s.add_argument("--assigned-to")
    s.add_argument("--comment")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the alert id")

    s = sub.add_parser("purge", help="tier D: purge items found by an eDiscovery search")
    s.add_argument("case_id")
    s.add_argument("search_id")
    s.add_argument("--purge-type", default="recoverable", choices=["recoverable", "permanentlyDelete"])
    s.add_argument("--purge-areas", default="mailboxes", choices=["mailboxes", "teamsMessages"])
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the search id")

    a = p.parse_args()
    if a.cmd == "alerts":
        cmd_alerts(a)
    elif a.cmd == "dlp-alerts":
        cmd_alerts(a, "dataLossPrevention")
    elif a.cmd == "alert":
        emit(call("GET", graph(f"/security/alerts_v2/{q(a.alert_id)}"))[0])
    elif a.cmd == "audit-search":
        cmd_audit_search(a)
    elif a.cmd == "audit-records":
        emit(paged(graph(f"/security/auditLog/queries/{q(a.query_id)}/records"), a.limit))
    elif a.cmd == "audit-queries":
        emit(paged(graph("/security/auditLog/queries"), 1000))
    elif a.cmd == "activity":
        cmd_activity(a)
    elif a.cmd == "ediscovery-cases":
        emit(paged(graph("/security/cases/ediscoveryCases"), 1000))
    elif a.cmd == "ediscovery-searches":
        emit(paged(graph(f"/security/cases/ediscoveryCases/{q(a.case_id)}/searches"), 1000))
    elif a.cmd == "update-alert":
        body = {k: v for k, v in (("status", a.status), ("classification", a.classification),
                                  ("determination", a.determination), ("assignedTo", a.assigned_to)) if v}
        if body:
            gated(a, "dlp.update_incident", a.alert_id, "PATCH", graph(f"/security/alerts_v2/{q(a.alert_id)}"), body, "R*")
        if a.comment:
            gated(a, "dlp.update_incident", a.alert_id, "POST", graph(f"/security/alerts_v2/{q(a.alert_id)}/comments"),
                  {"@odata.type": "microsoft.graph.security.alertComment", "comment": a.comment}, "R*")
        if not body and not a.comment:
            die("nothing to update: pass --status, --classification, --determination, --assigned-to or --comment")
    elif a.cmd == "purge":
        gated(a, "email.purge", a.search_id, "POST",
              graph(f"/security/cases/ediscoveryCases/{q(a.case_id)}/searches/{q(a.search_id)}/purgeData"),
              {"purgeType": a.purge_type, "purgeAreas": a.purge_areas}, "D")


if __name__ == "__main__":
    main()
