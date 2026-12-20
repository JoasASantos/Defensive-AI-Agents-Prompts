#!/usr/bin/env python3
"""ESET Connect API helper (ESET PROTECT Cloud / ESET Inspect) for blue-team agents.

Status: NOT tested against a live tenant. Python 3 standard library only.
Docs: https://help.eset.com/eset_connect/en-US/  (Swagger: https://eu.esetconnect.eset.systems/swagger/)
Auth: OAuth2 password grant for an ESET Connect API user (Integrations enabled).
Permissions: read-only API user for read subcommands; a separate response user for isolate/release.

Environment:
  ESET_REGION        eu | de | us | jpn | ca   (default eu; non-EU host prefixes TODO-verify)
  ESET_API_USER      API user name
  ESET_API_PASSWORD  API user password

Read-only by default. 'isolate' and 'release' only print a dry run unless both
--execute and --confirm <deviceUuid> (matching the target) are given.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/eset-protect"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def since_to_rfc3339(value):
    """'24h', '7d', '30m' or an ISO timestamp -> RFC 3339 UTC."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[unit]
        t = dt.datetime.now(dt.timezone.utc) - delta
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    return value


class Client:
    def __init__(self):
        self.region = os.environ.get("ESET_REGION", "eu")
        self.user = os.environ.get("ESET_API_USER")
        self.password = os.environ.get("ESET_API_PASSWORD")
        if not self.user or not self.password:
            die("Set ESET_API_USER and ESET_API_PASSWORD (and ESET_REGION).")
        self.token = None

    def host(self, service):
        return "https://%s.%s.eset.systems" % (self.region, service)

    def _open(self, req):
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    body = r.read().decode("utf-8") or "{}"
                    if r.status == 202:
                        return {"_status": 202, "_note": "Result cached by ESET Connect; retry later",
                                "response_id": r.headers.get("response-id")}
                    return json.loads(body)
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    wait = int(e.headers.get("Retry-After") or 2 ** attempt)
                    time.sleep(min(wait, 60))
                    continue
                detail = e.read().decode("utf-8", "replace")[:500]
                die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("Network error: %s" % e.reason)
        die("Too many retries")

    def login(self):
        data = urllib.parse.urlencode({"grant_type": "password", "username": self.user,
                                       "password": self.password}).encode()
        req = urllib.request.Request(self.host("business-account.iam") + "/oauth/token", data=data,
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "User-Agent": UA}, method="POST")
        tok = self._open(req)
        self.token = tok.get("access_token")
        if not self.token:
            die("Authentication failed (no access_token)")

    def call(self, method, service, path, params=None, body=None):
        if not self.token:
            self.login()
        url = self.host(service) + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")}, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": UA})
        return self._open(req)

    def paged(self, service, path, key, params, limit):
        out, token = [], None
        params = dict(params or {})
        while True:
            params["pageSize"] = min(1000, max(1, limit - len(out)))
            params["pageToken"] = token
            page = self.call("GET", service, path, params)
            out.extend(page.get(key, []))
            token = page.get("nextPageToken")
            if not token or len(out) >= limit:
                return out[:limit]


def main():
    p = argparse.ArgumentParser(description="ESET Connect read helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("detections", help="List detections (v2)")
    s.add_argument("--since", default="24h"); s.add_argument("--until"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("detection", help="Get one detection"); s.add_argument("uuid")
    s = sub.add_parser("detection-groups", help="List detection groups")
    s.add_argument("--device"); s.add_argument("--since", default="7d"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("incidents", help="List incidents (AIP-160 filter)")
    s.add_argument("--filter"); s.add_argument("--order-by"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("incident", help="Get one incident"); s.add_argument("uuid")
    s = sub.add_parser("devices", help="List devices")
    s.add_argument("--name", action="append", help="exact display name, repeatable")
    s.add_argument("--status", help="functionalityStatus enum"); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("device", help="Get one device"); s.add_argument("uuid")
    s = sub.add_parser("executables", help="List executables (prevalence, block state)")
    s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("vulns", help="Device vulnerabilities")
    s.add_argument("--device"); s.add_argument("--group"); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("quarantine", help="Quarantined objects")
    s.add_argument("--file-name"); s.add_argument("--since"); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("tasks", help="List device tasks"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("task-runs", help="Runs of a device task"); s.add_argument("uuid")
    s.add_argument("--limit", type=int, default=100)
    for name, action in (("isolate", "StartNetworkIsolation"), ("release", "EndNetworkIsolation")):
        s = sub.add_parser(name, help="TIER C: %s task (dry run unless --execute --confirm)" % action)
        s.add_argument("device_uuid"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
        s.add_argument("--reason", default="IR containment"); s.set_defaults(task_action=action)

    a = p.parse_args()
    c = Client()

    if a.cmd == "detections":
        res = c.paged("incident-management", "/v2/detections", "detections",
                      {"startTime": since_to_rfc3339(a.since), "endTime": since_to_rfc3339(a.until) if a.until else None},
                      a.limit)
    elif a.cmd == "detection":
        res = c.call("GET", "incident-management", "/v2/detections/" + urllib.parse.quote(a.uuid))
    elif a.cmd == "detection-groups":
        res = c.paged("incident-management", "/v2/detection-groups", "detectionGroups",
                      {"deviceUuid": a.device, "startTime": since_to_rfc3339(a.since)}, a.limit)
    elif a.cmd == "incidents":
        res = c.paged("incident-management", "/v2/incidents", "incidents",
                      {"filter": a.filter, "orderBy": a.order_by}, a.limit)
    elif a.cmd == "incident":
        res = c.call("GET", "incident-management", "/v2/incidents/" + urllib.parse.quote(a.uuid))
    elif a.cmd == "devices":
        res = c.paged("device-management", "/v1/devices", "devices",
                      {"displayNames": a.name, "functionalityStatus": a.status}, a.limit)
    elif a.cmd == "device":
        res = c.call("GET", "device-management", "/v1/devices/" + urllib.parse.quote(a.uuid))
    elif a.cmd == "executables":
        res = c.paged("application-management", "/v1/executables", "executables", {}, a.limit)
    elif a.cmd == "vulns":
        res = c.paged("vulnerability-management", "/v1/device-vulnerabilities", "vulnerabilities",
                      {"deviceUuid": a.device, "deviceGroupUuid": a.group}, a.limit)
    elif a.cmd == "quarantine":
        res = c.paged("quarantine-management", "/v1/quarantined-objects", "objects",
                      {"filter.fileName": a.file_name,
                       "filter.quarantineTime.startTime": since_to_rfc3339(a.since) if a.since else None}, a.limit)
    elif a.cmd == "tasks":
        res = c.paged("automation", "/v1/device_tasks", "tasks", {}, a.limit)
    elif a.cmd == "task-runs":
        res = c.paged("automation", "/v1/device_tasks/%s/runs" % urllib.parse.quote(a.uuid), "taskRuns", {}, a.limit)
    elif a.cmd in ("isolate", "release"):
        expire = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = {"task": {"displayName": "%s %s" % (a.task_action, a.device_uuid), "description": a.reason,
                         "action": {"name": a.task_action},
                         "targets": {"devicesUuids": [a.device_uuid]},
                         "triggers": [{"manual": {"expireTime": expire}}]}}
        plan = {"tier": "C", "would_call": "POST https://%s.automation.eset.systems/v1/device_tasks" % c.region,
                "body": body}
        if not a.execute or a.confirm != a.device_uuid:
            plan["dry_run"] = True
            plan["note"] = "Re-run with --execute --confirm %s after human approval" % a.device_uuid
            print(json.dumps(plan, indent=2))
            return
        res = c.call("POST", "automation", "/v1/device_tasks", body=body)
    else:
        die("unknown command")
    # Response list keys follow ESET's OpenAPI specs (detections, detectionGroups, incidents, devices, executables,
    # vulnerabilities, objects, tasks, taskRuns).
    print(json.dumps(res, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
