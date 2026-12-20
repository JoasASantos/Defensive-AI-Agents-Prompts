#!/usr/bin/env python3
"""TheHive 5/6 + Cortex read-mostly API helper for blue-team agents.

Status: NOT tested against a live instance. Endpoints taken from the official docs (checked 2026-12):
  TheHive API (OpenAPI): https://docs.strangebee.com/thehive/api-docs/  (spec: .../api-docs/docs.yaml)
  Cortex API guide:      https://docs.strangebee.com/cortex/api/api-guide/
Python 3 standard library only.

Environment:
  THEHIVE_URL            https://thehive.example.org
  THEHIVE_API_KEY        API key of a read-only (analyst "read-only" profile) user
  THEHIVE_ORGANISATION   optional, sent as X-Organisation
  THEHIVE_RESPONSE_API_KEY  optional separate key used only for --execute actions
  CORTEX_URL, CORTEX_API_KEY  optional, for direct Cortex reads (analyzers, jobs)
Permissions: read only for read commands; `manageAnalyse` for analyze, `manageAction` for respond.

Read subcommands (TheHive):
  cases [--since 7d] [--severity N] [--stage New|InProgress|Closed] [--limit 100]
  case <id|number>           case + observables + tasks
  alerts [--since 24h] [--limit 100]
  alert <id>                 alert + observables
  observable <value>         where an observable value appears (cases and alerts)
  analyzers [--data-type ip] analyzers available through TheHive's Cortex connector
  job <job_id>               Cortex job via TheHive connector (includes report)
Read subcommands (Cortex direct):
  cortex-analyzers           GET /api/analyzer
  cortex-job <job_id>        GET /api/job/{id}/report
Gated (dry-run unless --execute --confirm <target>):
  analyze <observable_id> <analyzer_id> <cortex_id>    tier E (sends observable to analyzer, may be 3rd-party)
  respond <object_type> <object_id> <responder_id> <cortex_id>   tier C (responder action)
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def http(base, key, method, path, body=None, org=None, retries=5):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + key)
        req.add_header("Accept", "application/json")
        if org:
            req.add_header("X-Organisation", org)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503) and attempt < retries - 1:
                time.sleep(min(int(e.headers.get("Retry-After", 0) or 2 ** attempt), 60))
                continue
            die("HTTP %s on %s %s: %s" % (e.code, method, path, e.read()[:500].decode(errors="replace")))
        except urllib.error.URLError as e:
            die("Connection error: %s" % e.reason)
    die("Retries exhausted")


def hive(method, path, body=None, response=False):
    url = os.environ.get("THEHIVE_URL")
    key = (os.environ.get("THEHIVE_RESPONSE_API_KEY") if response else None) or os.environ.get("THEHIVE_API_KEY")
    if not url or not key:
        die("Set THEHIVE_URL and THEHIVE_API_KEY")
    return http(url, key, method, path, body, os.environ.get("THEHIVE_ORGANISATION"))


def cortex(method, path, body=None):
    url, key = os.environ.get("CORTEX_URL"), os.environ.get("CORTEX_API_KEY")
    if not url or not key:
        die("Set CORTEX_URL and CORTEX_API_KEY")
    return http(url, key, method, path, body)


def since_ms(s):
    n, unit = int(s[:-1]), s[-1]
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}.get(unit)
    if delta is None:
        die("--since must look like 30m, 24h or 7d")
    return int((dt.datetime.now(dt.timezone.utc) - delta).timestamp() * 1000)


def query(chain, limit, page_size=100):
    """Run a /api/v1/query chain with from/to paging until limit."""
    out, start = [], 0
    while len(out) < limit:
        size = min(page_size, limit - len(out))
        body = {"query": chain + [{"_name": "page", "from": start, "to": start + size}]}
        batch = hive("POST", "/api/v1/query", body)
        if not isinstance(batch, list):
            return batch
        out.extend(batch)
        if len(batch) < size:
            break
        start += size
    return out


def filters(a, extra=None):
    conds = list(extra or [])
    if getattr(a, "since", None):
        conds.append({"_gte": {"_field": "_createdAt", "_value": since_ms(a.since)}})
    if getattr(a, "severity", None):
        conds.append({"_eq": {"_field": "severity", "_value": a.severity}})
    if getattr(a, "stage", None):
        conds.append({"_eq": {"_field": "stage", "_value": a.stage}})
    if not conds:
        return []
    return [{"_name": "filter", "_and": conds}] if len(conds) > 1 else [dict({"_name": "filter"}, **conds[0])]


SORT = [{"_name": "sort", "_fields": [{"_createdAt": "desc"}]}]


def gated(plan, target, a):
    if not a.execute or a.confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm %s after approval." % target)
        return None
    return True


def main():
    p = argparse.ArgumentParser(description="TheHive + Cortex API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("cases")
    s.add_argument("--since")
    s.add_argument("--severity", type=int, choices=[1, 2, 3, 4])
    s.add_argument("--stage", choices=["New", "InProgress", "Closed"])
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("case").add_argument("id")
    s = sub.add_parser("alerts")
    s.add_argument("--since")
    s.add_argument("--severity", type=int, choices=[1, 2, 3, 4])
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("alert").add_argument("id")
    s = sub.add_parser("observable")
    s.add_argument("value")
    s.add_argument("--limit", type=int, default=100)
    sub.add_parser("analyzers").add_argument("--data-type")
    sub.add_parser("job").add_argument("job_id")
    sub.add_parser("cortex-analyzers")
    sub.add_parser("cortex-job").add_argument("job_id")
    s = sub.add_parser("analyze")
    for x in ("observable_id", "analyzer_id", "cortex_id"):
        s.add_argument(x)
    s = sub.add_parser("respond")
    s.add_argument("object_type", choices=["case", "alert", "observable", "task", "log"])
    for x in ("object_id", "responder_id", "cortex_id"):
        s.add_argument(x)
    for s in (sub.choices["analyze"], sub.choices["respond"]):
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default="")
    a = p.parse_args()

    if a.cmd == "cases":
        out = query([{"_name": "listCase"}] + filters(a) + SORT, a.limit)
    elif a.cmd == "case":
        out = {
            "case": hive("GET", "/api/v1/case/%s" % a.id),
            "observables": query([{"_name": "getCase", "idOrName": a.id}, {"_name": "observables"}], 500),
            "tasks": query([{"_name": "getCase", "idOrName": a.id}, {"_name": "tasks"}], 200),
        }
    elif a.cmd == "alerts":
        out = query([{"_name": "listAlert"}] + filters(a) + SORT, a.limit)
    elif a.cmd == "alert":
        out = {
            "alert": hive("GET", "/api/v1/alert/%s" % a.id),
            "observables": query([{"_name": "getAlert", "idOrName": a.id}, {"_name": "observables"}], 500),
        }
    elif a.cmd == "observable":
        out = query([{"_name": "listObservable"}, {"_name": "filter", "_eq": {"_field": "data", "_value": a.value}}] + SORT, a.limit)
    elif a.cmd == "analyzers":
        path = "/api/v1/connector/cortex/analyzer" + ("/type/%s" % a.data_type if a.data_type else "")
        out = hive("GET", path)
    elif a.cmd == "job":
        out = hive("GET", "/api/v1/connector/cortex/job/%s" % a.job_id)
    elif a.cmd == "cortex-analyzers":
        out = cortex("GET", "/api/analyzer")
    elif a.cmd == "cortex-job":
        out = cortex("GET", "/api/job/%s/report" % a.job_id)
    elif a.cmd == "analyze":
        body = {"analyzerId": a.analyzer_id, "cortexId": a.cortex_id, "artifactId": a.observable_id}
        out = {"action": "thehive.cortex_job", "tier": "E", "request": body}
        if gated(out, a.observable_id, a):
            out["result"] = hive("POST", "/api/v1/connector/cortex/job", body, response=True)
    else:
        body = {"responderId": a.responder_id, "cortexId": a.cortex_id, "objectType": a.object_type, "objectId": a.object_id}
        out = {"action": "thehive.cortex_responder", "tier": "C", "request": body}
        if gated(out, a.object_id, a):
            out["result"] = hive("POST", "/api/v1/connector/cortex/action", body, response=True)
    json.dump(out, sys.stdout, indent=2, default=str)
    print()


if __name__ == "__main__":
    main()
