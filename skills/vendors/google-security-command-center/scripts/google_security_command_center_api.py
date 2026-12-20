#!/usr/bin/env python3
"""google_security_command_center_api.py - read-first CLI for Google Cloud Security Command Center (v2),
Cloud Asset Inventory and Cloud Logging. Python 3 standard library only.

Tested status: NOT tested against a live tenant. Endpoints follow the official REST docs below.
Docs:
  SCC v2 findings.list  https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.locations.findings/list
  SCC v2 setMute        https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.findings/setMute
  SCC v2 setState       https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.findings/setState
  CAI searchAllResources   https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources
  CAI searchAllIamPolicies https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies
  Logging entries.list  https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list

OAuth scope: https://www.googleapis.com/auth/cloud-platform
Roles (read): roles/securitycenter.findingsViewer, roles/cloudasset.viewer, roles/logging.viewer
Roles (mute/state, R*): roles/securitycenter.findingsMuteSetter, roles/securitycenter.findingsStateSetter

Auth (environment variables only):
  GOOGLE_OAUTH_ACCESS_TOKEN   access token, e.g. `gcloud auth print-access-token` (preferred; stdlib cannot sign JWTs)
  If unset, the script tries the GCE/GKE/Cloud Run metadata server (workload identity).
  SCC_ENDPOINT                default https://securitycenter.googleapis.com (regional endpoints: TODO-verify)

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

SCC = os.environ.get("SCC_ENDPOINT", "https://securitycenter.googleapis.com").rstrip("/")
CAI = "https://cloudasset.googleapis.com"
LOGGING = "https://logging.googleapis.com"
METADATA = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
_TOKEN = None


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def token():
    global _TOKEN
    if _TOKEN:
        return _TOKEN
    _TOKEN = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN")
    if not _TOKEN:
        try:
            req = urllib.request.Request(METADATA, headers={"Metadata-Flavor": "Google"})
            with urllib.request.urlopen(req, timeout=3) as r:
                _TOKEN = json.load(r)["access_token"]
        except Exception:
            die("Set GOOGLE_OAUTH_ACCESS_TOKEN (gcloud auth print-access-token) or run on GCP with a service account")
    return _TOKEN


def call(method, url, body=None, retries=6):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Bearer " + token())
        req.add_header("Content-Type", "application/json")
        quota_project = os.environ.get("GOOGLE_CLOUD_QUOTA_PROJECT")
        if quota_project:
            req.add_header("x-goog-user-project", quota_project)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 503) and attempt < retries - 1:
                ra = e.headers.get("Retry-After")
                delay = float(ra) if ra and ra.isdigit() else 2 ** attempt
                time.sleep(min(delay, 60))
                continue
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {e.read().decode(errors='replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("retries exhausted")


def since_rfc3339(since):
    m = re.fullmatch(r"(\d+)([hd])", since)
    if not m:
        die("--since must look like 24h or 7d")
    n = int(m.group(1))
    dt = datetime.now(timezone.utc) - (timedelta(hours=n) if m.group(2) == "h" else timedelta(days=n))
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def check_parent(p):
    if not re.fullmatch(r"(organizations|folders|projects)/[A-Za-z0-9_\-]+", p):
        die("--parent must be organizations/<id>, folders/<id> or projects/<id>")
    return p


def cmd_findings(a):
    parent = f"{check_parent(a.parent)}/sources/{a.source}/locations/{a.location}"
    clauses = []
    if a.state:
        clauses.append(f'state="{a.state}"')
    if a.finding_class:
        clauses.append(f'finding_class="{a.finding_class}"')
    if a.severity:
        clauses.append("(" + " OR ".join(f'severity="{s.strip().upper()}"' for s in a.severity.split(",")) + ")")
    if a.category:
        clauses.append(f'category="{a.category}"')
    if a.since:
        clauses.append(f'event_time >= "{since_rfc3339(a.since)}"')  # field spelling: TODO-verify (event_time vs eventTime)
    if not a.include_muted:
        clauses.append('-mute="MUTED"')
    if a.filter:
        clauses.append(f"({a.filter})")
    params = {"pageSize": min(a.limit, 1000), "orderBy": a.order_by}
    if clauses:
        params["filter"] = " AND ".join(clauses)
    out, tok = [], None
    while len(out) < a.limit:
        if tok:
            params["pageToken"] = tok
        page = call("GET", f"{SCC}/v2/{parent}/findings?{urllib.parse.urlencode(params)}")
        out.extend(page.get("listFindingsResults", []))
        tok = page.get("nextPageToken")
        if not tok:
            break
    print(json.dumps(out[: a.limit], indent=2))


def cmd_finding(a):
    # v2 has no findings.get; list across sources with a name filter.
    m = re.fullmatch(r"((organizations|folders|projects)/[^/]+)/sources/[^/]+(/locations/[^/]+)?/findings/[^/]+", a.name)
    if not m:
        die("pass the full finding name: <parent>/sources/<sid>/locations/<loc>/findings/<fid>")
    loc = (m.group(3) or "/locations/global")
    q = urllib.parse.urlencode({"filter": f'name="{a.name}"', "pageSize": 1})
    print(json.dumps(call("GET", f"{SCC}/v2/{m.group(1)}/sources/-{loc}/findings?{q}").get("listFindingsResults", []), indent=2))


def cai_search(kind, a):
    params = {"query": a.query or "", "pageSize": min(a.limit, 500)}
    if getattr(a, "asset_type", None):
        params["assetTypes"] = a.asset_type
    out, tok = [], None
    while len(out) < a.limit:
        if tok:
            params["pageToken"] = tok
        page = call("GET", f"{CAI}/v1/{a.scope}:{kind}?{urllib.parse.urlencode(params, doseq=True)}")
        out.extend(page.get("results", []))
        tok = page.get("nextPageToken")
        if not tok:
            break
    print(json.dumps(out[: a.limit], indent=2))


def cmd_assets(a):
    cai_search("searchAllResources", a)


def cmd_iam(a):
    cai_search("searchAllIamPolicies", a)


def cmd_logs(a):
    flt = f'timestamp >= "{since_rfc3339(a.since)}"'
    if a.filter:
        flt += f" AND ({a.filter})"
    body = {"resourceNames": [a.resource], "filter": flt, "orderBy": "timestamp desc", "pageSize": min(a.limit, 1000)}
    out = []
    while len(out) < a.limit:
        page = call("POST", f"{LOGGING}/v2/entries:list", body)
        out.extend(page.get("entries", []))
        tok = page.get("nextPageToken")
        if not tok:
            break
        body["pageToken"] = tok
    print(json.dumps(out[: a.limit], indent=2))


def gated(a, verb, payload):
    if not re.fullmatch(r"(organizations|folders|projects)/[^/]+/sources/[^/]+(/locations/[^/]+)?/findings/[^/]+", a.name):
        die("--name must be the full finding name")
    url = f"{SCC}/v2/{a.name}:{verb}"
    plan = {"action": "siem.update_alert", "tier": "R*", "method": "POST", "url": url, "body": payload}
    if not a.execute or a.confirm != a.name.rsplit("/", 1)[-1]:
        plan.update(dry_run=True, hint="add --execute --confirm <finding-id> to run")
        print(json.dumps(plan, indent=2))
        return
    plan["result"] = call("POST", url, payload)
    plan["executed"] = True
    print(json.dumps(plan, indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    s = p.add_subparsers(dest="cmd", required=True)

    x = s.add_parser("findings", help="list SCC findings (v2)")
    x.add_argument("--parent", required=True, help="organizations/<id> | folders/<id> | projects/<id>")
    x.add_argument("--source", default="-"); x.add_argument("--location", default="global")
    x.add_argument("--state", default="ACTIVE"); x.add_argument("--finding-class", help="THREAT, VULNERABILITY, MISCONFIGURATION, OBSERVATION, TOXIC_COMBINATION ...")
    x.add_argument("--severity", help="comma list: CRITICAL,HIGH,MEDIUM,LOW"); x.add_argument("--category")
    x.add_argument("--since", help="e.g. 24h, 7d (event time)"); x.add_argument("--filter", help="extra AIP-160 filter")
    x.add_argument("--include-muted", action="store_true"); x.add_argument("--order-by", default="event_time desc")
    x.add_argument("--limit", type=int, default=100); x.set_defaults(fn=cmd_findings)

    x = s.add_parser("finding", help="get one finding by full name"); x.add_argument("name"); x.set_defaults(fn=cmd_finding)

    for name, fn, hlp in (("assets", cmd_assets, "Cloud Asset searchAllResources"), ("iam", cmd_iam, "Cloud Asset searchAllIamPolicies")):
        x = s.add_parser(name, help=hlp)
        x.add_argument("--scope", required=True, help="organizations/<id> | folders/<id> | projects/<id>")
        x.add_argument("--query", default="", help='CAI query, e.g. "labels.env:prod" or "policy:allUsers"')
        if name == "assets":
            x.add_argument("--asset-type", action="append", help="e.g. compute.googleapis.com/Instance (repeatable)")
        x.add_argument("--limit", type=int, default=200); x.set_defaults(fn=fn)

    x = s.add_parser("logs", help="Cloud Logging entries.list (audit logs)")
    x.add_argument("--resource", required=True, help="projects/<p> | organizations/<id> | folders/<id>")
    x.add_argument("--filter", help='Logging query, e.g. logName:"cloudaudit.googleapis.com%%2Factivity"')
    x.add_argument("--since", default="24h"); x.add_argument("--limit", type=int, default=500); x.set_defaults(fn=cmd_logs)

    x = s.add_parser("set-mute", help="R*: mute/unmute a finding (dry-run unless --execute --confirm)")
    x.add_argument("--name", required=True); x.add_argument("--mute", required=True, choices=["MUTED", "UNMUTED"])
    x.add_argument("--execute", action="store_true"); x.add_argument("--confirm")
    x.set_defaults(fn=lambda a: gated(a, "setMute", {"mute": a.mute}))

    x = s.add_parser("set-state", help="R*: set finding state ACTIVE/INACTIVE (dry-run unless --execute --confirm)")
    x.add_argument("--name", required=True); x.add_argument("--state", required=True, choices=["ACTIVE", "INACTIVE"])
    x.add_argument("--execute", action="store_true"); x.add_argument("--confirm")
    x.set_defaults(fn=lambda a: gated(a, "setState", {"state": a.state}))

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
