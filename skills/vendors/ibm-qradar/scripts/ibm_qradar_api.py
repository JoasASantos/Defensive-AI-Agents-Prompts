#!/usr/bin/env python3
"""Read-only CLI for the IBM QRadar SIEM REST API.

Tested status: NOT tested against a live tenant. Written from IBM's public API docs.
Docs: https://www.ibm.com/docs/en/SS42VS_SHR/com.ibm.qradarapi.doc/c_rest_api_getting_started.html
Required: an authorized service token whose user role can view offenses, Log Activity, Network
Activity, assets and reference data (no admin, no write capabilities needed).

Environment:
  QRADAR_HOST         console hostname (no scheme)
  QRADAR_TOKEN        authorized service token (sent as the SEC header)
  QRADAR_API_VERSION  API version header (default 20.0)
  QRADAR_CA_BUNDLE    optional path to a CA bundle for self-signed consoles

Standard library only. JSON on stdout; errors on stderr with a non-zero exit code.
Creating an Ariel search is a read operation. This script never changes offenses or reference data.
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


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def since_ms(since):
    mult = {"m": 60, "h": 3600, "d": 86400}
    try:
        return int((time.time() - int(since[:-1]) * mult[since[-1]]) * 1000)
    except (ValueError, KeyError):
        die("--since must look like 30m, 24h or 7d")


class Client:
    def __init__(self):
        host = os.environ.get("QRADAR_HOST")
        token = os.environ.get("QRADAR_TOKEN")
        if not host or not token:
            die("QRADAR_HOST and QRADAR_TOKEN must be set")
        self.base = f"https://{host}/api"
        self.headers = {"SEC": token, "Version": os.environ.get("QRADAR_API_VERSION", "20.0"),
                        "Accept": "application/json"}
        ca = os.environ.get("QRADAR_CA_BUNDLE")
        self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

    def call(self, method, path, params=None, headers=None, retries=5):
        url = f"{self.base}/{path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        h = dict(self.headers, **(headers or {}))
        delay = 2
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, method=method, headers=h)
            try:
                with urllib.request.urlopen(req, timeout=120, context=self.ctx) as resp:
                    body = resp.read().decode("utf-8")
                    return json.loads(body) if body else {}, resp.headers
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < retries:
                    wait = int(e.headers.get("Retry-After", delay))
                    print(f"warn: HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    delay = min(delay * 2, 60)
                    continue
                die(f"HTTP {e.code} for {path}: {e.read().decode('utf-8', 'replace')[:2000]}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die("retries exhausted")

    def ranged(self, path, limit, params=None, page=100, key=None):
        """Page with the Range header (items=start-end, inclusive)."""
        out, start = [], 0
        while len(out) < limit:
            end = start + min(page, limit - len(out)) - 1
            data, hdrs = self.call("GET", path, params, {"Range": f"items={start}-{end}"})
            items = data.get(key, []) if key else data
            if not isinstance(items, list):
                return data
            out.extend(items)
            total = None
            cr = hdrs.get("Content-Range", "")
            if "/" in cr:
                try:
                    total = int(cr.rsplit("/", 1)[1])
                except ValueError:
                    total = None
            if not items or len(items) < end - start + 1 or (total is not None and end + 1 >= total):
                break
            start = end + 1
        return out[:limit]


def main():
    p = argparse.ArgumentParser(description="Read-only IBM QRadar API CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("offenses", help="List offenses")
    s.add_argument("--status", choices=["OPEN", "HIDDEN", "CLOSED"], default="OPEN")
    s.add_argument("--since", default="24h", help="by start_time (30m, 24h, 7d)")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--filter", help="extra QRadar filter expression, ANDed")

    s = sub.add_parser("offense", help="Get one offense")
    s.add_argument("offense_id", type=int)

    s = sub.add_parser("notes", help="Notes of an offense")
    s.add_argument("offense_id", type=int)

    s = sub.add_parser("aql", help="Run an AQL query (Ariel search) and return results")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=600, help="seconds to wait for completion")

    s = sub.add_parser("rules", help="List analytics rules")
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("--filter")

    s = sub.add_parser("assets", help="List assets")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--filter")

    s = sub.add_parser("reference-set", help="Get a legacy reference set with its elements")
    s.add_argument("name")

    s = sub.add_parser("log-sources", help="List log sources")
    s.add_argument("--limit", type=int, default=1000)

    args = p.parse_args()
    c = Client()

    if args.cmd == "offenses":
        flt = f'status="{args.status}" and start_time >= {since_ms(args.since)}'
        if args.filter:
            flt += f" and ({args.filter})"
        data = c.ranged("siem/offenses", args.limit, {"filter": flt, "sort": "-start_time"})
    elif args.cmd == "offense":
        data, _ = c.call("GET", f"siem/offenses/{args.offense_id}")
    elif args.cmd == "notes":
        data = c.ranged(f"siem/offenses/{args.offense_id}/notes", 500)
    elif args.cmd == "aql":
        q = args.query.strip()
        if not q.upper().startswith("SELECT"):
            die("only SELECT queries are allowed")
        created, _ = c.call("POST", "ariel/searches", {"query_expression": q})
        sid = created.get("search_id")
        if not sid:
            die(f"no search_id returned: {created}")
        deadline, wait = time.time() + args.timeout, 2
        while True:
            st, _ = c.call("GET", f"ariel/searches/{sid}")
            status = st.get("status")
            if status == "COMPLETED":
                break
            if status in ("CANCELED", "ERROR"):
                die(f"search {sid} ended with status {status}: {st.get('error_messages')}")
            if time.time() > deadline:
                die(f"search {sid} still {status} after {args.timeout}s (left running; reuse the id)")
            time.sleep(wait)
            wait = min(wait * 2, 15)
        res, _ = c.call("GET", f"ariel/searches/{sid}/results", headers={"Range": f"items=0-{args.limit - 1}"})
        data = {"search_id": sid, "record_count": st.get("record_count"), "results": res}
    elif args.cmd == "rules":
        data = c.ranged("analytics/rules", args.limit, {"filter": args.filter})
    elif args.cmd == "assets":
        data = c.ranged("asset_model/assets", args.limit, {"filter": args.filter})
    elif args.cmd == "reference-set":
        data, _ = c.call("GET", f"reference_data/sets/{urllib.parse.quote(args.name, safe='')}")
    elif args.cmd == "log-sources":
        data = c.ranged("config/event_sources/log_source_management/log_sources", args.limit)
    else:
        die("unknown command")

    json.dump(data, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
