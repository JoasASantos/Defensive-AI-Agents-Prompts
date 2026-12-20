#!/usr/bin/env python3
"""Read-only CLI for the Google Security Operations (Chronicle) REST API.

Tested status: NOT tested against a live tenant. Written from the public API reference.
Docs: https://docs.cloud.google.com/chronicle/docs/reference/rest
Required: an OAuth 2.0 access token with scope https://www.googleapis.com/auth/cloud-platform
(or .../auth/chronicle) for an identity holding roles/chronicle.viewer.

Environment:
  GOOGLE_OAUTH_ACCESS_TOKEN  bearer token (e.g. `gcloud auth print-access-token`)
  CHRONICLE_PROJECT_ID       GCP project of the SecOps instance
  CHRONICLE_CUSTOMER_ID      SecOps instance (customer) ID
  CHRONICLE_REGION           instance location: us, eu, europe, europe-west2, ... (default: us)

Standard library only. Output: JSON on stdout; errors on stderr with a non-zero exit code.
This script never changes state.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def env(name, default=None):
    val = os.environ.get(name, default)
    if not val:
        die(f"environment variable {name} is not set")
    return val


def parse_since(since):
    units = {"m": "minutes", "h": "hours", "d": "days"}
    try:
        n, u = int(since[:-1]), since[-1]
        return datetime.now(timezone.utc) - timedelta(**{units[u]: n})
    except (ValueError, KeyError):
        die("--since must look like 30m, 24h or 7d")


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Client:
    def __init__(self):
        self.token = env("GOOGLE_OAUTH_ACCESS_TOKEN")
        region = os.environ.get("CHRONICLE_REGION", "us")
        self.base = f"https://{region}-chronicle.googleapis.com"
        self.instance = (f"projects/{env('CHRONICLE_PROJECT_ID')}/locations/{region}"
                         f"/instances/{env('CHRONICLE_CUSTOMER_ID')}")

    def get(self, path, params=None, retries=5):
        url = f"{self.base}/{path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}",
                                                   "Accept": "application/json"})
        delay = 2
        for attempt in range(retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    return json.loads(resp.read().decode("utf-8") or "{}")
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < retries:
                    wait = int(e.headers.get("Retry-After", delay))
                    print(f"warn: HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    delay = min(delay * 2, 60)
                    continue
                body = e.read().decode("utf-8", "replace")[:2000]
                die(f"HTTP {e.code} for {path}: {body}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die("retries exhausted")

    def paged(self, path, key, limit, params=None):
        params = dict(params or {})
        out, token = [], None
        while len(out) < limit:
            params["pageSize"] = min(1000, limit - len(out))
            params["pageToken"] = token
            data = self.get(path, params)
            out.extend(data.get(key, []))
            token = data.get("nextPageToken")
            if not token:
                break
        return out[:limit]


def main():
    p = argparse.ArgumentParser(description="Read-only Google SecOps API CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("udm-search", help="Run a UDM search query")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("rule-alerts", help="Alerts from customer rules (legacySearchRulesAlerts)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("rules", help="List detection rules")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("rule", help="Get one rule (YARA-L text)")
    s.add_argument("rule_id")

    s = sub.add_parser("reference-lists", help="List reference lists")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("reference-list", help="Get one reference list")
    s.add_argument("name")

    args = p.parse_args()
    c = Client()
    end = datetime.now(timezone.utc)

    if args.cmd == "udm-search":
        data = c.get(f"v1beta/{c.instance}:udmSearch", {
            "query": args.query, "timeRange.startTime": iso(parse_since(args.since)),
            "timeRange.endTime": iso(end), "limit": min(args.limit, 10000)})
        if data.get("moreDataAvailable"):
            print("warn: moreDataAvailable=true, results truncated; narrow the time range", file=sys.stderr)
    elif args.cmd == "rule-alerts":
        data = c.get(f"v1alpha/{c.instance}/legacy:legacySearchRulesAlerts", {
            "timeRange.startTime": iso(parse_since(args.since)), "timeRange.endTime": iso(end),
            "maxNumAlertsToReturn": min(args.limit, 10000)})
        if data.get("tooManyAlerts"):
            print("warn: tooManyAlerts=true, results truncated", file=sys.stderr)
    elif args.cmd == "rules":
        data = {"rules": c.paged(f"v1beta/{c.instance}/rules", "rules", args.limit)}
    elif args.cmd == "rule":
        data = c.get(f"v1beta/{c.instance}/rules/{urllib.parse.quote(args.rule_id)}")
    elif args.cmd == "reference-lists":
        data = {"referenceLists": c.paged(f"v1beta/{c.instance}/referenceLists", "referenceLists", args.limit)}
    elif args.cmd == "reference-list":
        data = c.get(f"v1beta/{c.instance}/referenceLists/{urllib.parse.quote(args.name)}")
    else:
        die("unknown command")

    json.dump(data, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
