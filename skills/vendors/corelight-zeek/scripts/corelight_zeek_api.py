#!/usr/bin/env python3
"""corelight_zeek_api.py: read-only CLI for Zeek / Corelight / Suricata data.

Two data paths:
  1. Local logs (open-source Zeek, Corelight sensor exports, Suricata eve.json): Zeek TSV with #fields headers,
     Zeek/Corelight JSON lines, Suricata EVE JSON, optionally .gz. Subcommands: logs, top, beacon.
  2. Corelight Investigator GraphQL API (SaaS): inv-alerts, inv-detections, inv-logs.

Tested status : NOT tested against a live Investigator tenant. Local parsing tested only on synthetic samples.
Docs          : https://eu.investigator.corelight.com/docs/api.html (Investigator API, checked 2026-12)
                https://docs.zeek.org/en/master/logs/index.html (Zeek log formats)
                https://docs.suricata.io/en/latest/output/eve/eve-json-format.html (EVE format)
Auth          : Investigator API key as "Authorization: Bearer <key>" (keys created in Investigator UI,
                General Settings > API Keys). Env: CORELIGHT_INVESTIGATOR_API_KEY, CORELIGHT_INVESTIGATOR_REGION
                (us|eu|me|apac, default us) or CORELIGHT_INVESTIGATOR_URL (full /graphql URL).
Scopes        : the API is read-only for alerts, detections and log jobs; no response actions exist in this script.
Rate limits   : 50 requests/min, 250/hour, 5000/day (successful requests); 429 with Retry-After is handled.

Standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.

Examples:
  corelight_zeek_api.py logs /opt/zeek/logs/current/conn.log --where id.resp_h=203.0.113.10 --limit 50
  corelight_zeek_api.py logs dns.log.gz --contains query=evil-example.com
  corelight_zeek_api.py top /opt/zeek/logs/current/dns.log --by query --limit 20
  corelight_zeek_api.py beacon conn.log --min-count 20 --max-cv 0.2
  corelight_zeek_api.py logs eve.json --where event_type=alert --limit 100
  corelight_zeek_api.py inv-alerts --since 24h --min-score 5 --limit 200
  corelight_zeek_api.py inv-detections --status open --min-severity 3
  corelight_zeek_api.py inv-logs "#path=dns | query=*evil-example.com" --since 6h --result-size 1000
"""
import argparse
import collections
import datetime as dt
import gzip
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request

REGIONS = {
    "us": "https://api.investigator.corelight.com/graphql",
    "eu": "https://eu.api.investigator.corelight.com/graphql",
    "me": "https://me.api.investigator.corelight.com/graphql",
    "apac": "https://apac.api.investigator.corelight.com/graphql",
}
UA = "defensive-ai-agents-prompts/corelight-zeek-cli"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def since_seconds(since):
    units = {"m": 60, "h": 3600, "d": 86400}
    if since and since[-1] in units and since[:-1].isdigit():
        return int(since[:-1]) * units[since[-1]]
    die(f"bad --since value {since!r}; use forms like 30m, 6h, 2d")


# ---------------------------------------------------------------- local logs
def open_any(path):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def read_records(path):
    """Yield dicts from Zeek TSV (#fields header), Zeek JSON lines or Suricata EVE JSON."""
    fields, sep, unset, empty = None, "\t", "-", "(empty)"
    with open_any(path) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    raw = line.split(" ", 1)[1].strip()
                    sep = bytes(raw, "utf-8").decode("unicode_escape")
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                elif line.startswith("#unset_field"):
                    unset = line.split(sep)[1]
                elif line.startswith("#empty_field"):
                    empty = line.split(sep)[1]
                continue
            if not fields:
                continue
            vals = line.split(sep)
            rec = {}
            for k, v in zip(fields, vals):
                if v == unset:
                    v = None
                elif v == empty:
                    v = ""
                rec[k] = v
            yield rec


def get_field(rec, name):
    """Supports flat Zeek keys ('id.orig_h') and nested JSON ('alert.signature')."""
    if name in rec:
        return rec[name]
    cur = rec
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def parse_kv(items):
    out = []
    for it in items or []:
        if "=" not in it:
            die(f"filter must be field=value, got {it!r}")
        k, v = it.split("=", 1)
        out.append((k, v))
    return out


def matches(rec, where, contains):
    for k, v in where:
        if str(get_field(rec, k)) != v:
            return False
    for k, v in contains:
        val = get_field(rec, k)
        if val is None or v.lower() not in str(val).lower():
            return False
    return True


def ts_of(rec):
    t = rec.get("ts") or rec.get("timestamp")
    if t is None:
        return None
    try:
        return float(t)
    except (TypeError, ValueError):
        try:
            return dt.datetime.fromisoformat(str(t).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None


def cmd_logs(a):
    where, contains = parse_kv(a.where), parse_kv(a.contains)
    out = []
    for rec in read_records(a.file):
        if matches(rec, where, contains):
            out.append(rec)
            if len(out) >= a.limit:
                break
    return {"file": a.file, "returned": len(out), "records": out}


def cmd_top(a):
    where, contains = parse_kv(a.where), parse_kv(a.contains)
    c = collections.Counter()
    for rec in read_records(a.file):
        if matches(rec, where, contains):
            c[str(get_field(rec, a.by))] += 1
    return {"file": a.file, "by": a.by, "top": [{"value": k, "count": n} for k, n in c.most_common(a.limit)]}


def cmd_beacon(a):
    """Group conn records by (orig_h, resp_h, resp_p) and score interval regularity (coefficient of variation)."""
    groups = collections.defaultdict(list)
    for rec in read_records(a.file):
        t = ts_of(rec)
        o, r, p = get_field(rec, "id.orig_h"), get_field(rec, "id.resp_h"), get_field(rec, "id.resp_p")
        if t is None or not o or not r:
            continue
        groups[(o, r, str(p))].append(t)
    results = []
    for (o, r, p), times in groups.items():
        if len(times) < a.min_count:
            continue
        times.sort()
        deltas = [b - x for x, b in zip(times, times[1:]) if b - x > 0]
        if len(deltas) < 2:
            continue
        mean = sum(deltas) / len(deltas)
        sd = math.sqrt(sum((d - mean) ** 2 for d in deltas) / len(deltas))
        cv = sd / mean if mean else 0.0
        if cv <= a.max_cv:
            results.append({"orig_h": o, "resp_h": r, "resp_p": p, "connections": len(times),
                            "mean_interval_s": round(mean, 2), "cv": round(cv, 3),
                            "first_ts": times[0], "last_ts": times[-1]})
    results.sort(key=lambda x: (x["cv"], -x["connections"]))
    return {"file": a.file, "candidates": results[: a.limit],
            "note": "low cv = regular interval; check destination prevalence and allowlists before judging"}


# ------------------------------------------------------- Investigator GraphQL
def gql(query, variables):
    key = os.environ.get("CORELIGHT_INVESTIGATOR_API_KEY")
    if not key:
        die("missing environment variable CORELIGHT_INVESTIGATOR_API_KEY")
    url = os.environ.get("CORELIGHT_INVESTIGATOR_URL") or REGIONS.get(
        os.environ.get("CORELIGHT_INVESTIGATOR_REGION", "us").lower())
    if not url:
        die("CORELIGHT_INVESTIGATOR_REGION must be one of us, eu, me, apac")
    body = json.dumps({"query": query, "variables": variables}).encode()
    for attempt in range(6):
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + key, "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                wait = int(e.headers.get("Retry-After", "0") or 0) or min(60, 2 ** attempt * 2)
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"HTTP {e.code} {e.reason}: {e.read()[:500].decode(errors='replace')}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
        if data.get("errors"):
            die(f"GraphQL errors: {json.dumps(data['errors'])[:800]}")
        return data.get("data", {})
    die("giving up after repeated 429/5xx responses")


ALERTS_Q = """query Alerts($alert_filter: AlertFilterInput, $offset: Int, $size: Int, $sort: [SortParameterInput]) {
  alerts(alert_filter: $alert_filter, offset: $offset, size: $size, sort: $sort) {
    page_info { offset size total_items }
    alerts { alert_id score false_positive
      alert_info { alert_name alert_type content_id }
      alert_timestamp { start end observed }
      alert_entity { entity_id entity_name entity_type entity_category } } } }"""

DETECTIONS_Q = """query Detections($detection_filter: DetectionFilterInput, $offset: Int, $size: Int, $sort: [SortParameterInput]) {
  detections(detection_filter: $detection_filter, offset: $offset, size: $size, sort: $sort) {
    page_info { offset size total_items }
    detections { detection_id detection_status system_names
      alert_info { alert_name alert_type content_id }
      alert_entity { entity_id entity_name entity_type entity_category }
      detection_timestamp { start end } rank { severity } } } }"""

CREATE_JOB_Q = """mutation CreateLogJob($query: String!, $start_ts: Int!, $end_ts: Int!, $result_size: Int) {
  createLogJob(query: $query, start_ts: $start_ts, end_ts: $end_ts, result_size: $result_size) { job_id } }"""

POLL_JOB_Q = """query PollLogJob($job_id: String!, $page_size: Int, $page_offset: Int) {
  pollLogJob(job_id: $job_id, page_size: $page_size, page_offset: $page_offset) {
    job_id done num_of_events events pagination { page_offset page_size } } }"""


def paged_gql(query, root, item_key, variables, limit):
    out, offset = [], 0
    while len(out) < limit:
        size = min(100, limit - len(out))
        data = gql(query, dict(variables, offset=offset, size=size)).get(root) or {}
        items = data.get(item_key) or []
        out.extend(items)
        total = (data.get("page_info") or {}).get("total_items") or 0
        offset += len(items)
        if not items or offset >= total:
            break
    return out[:limit]


def cmd_inv_alerts(a):
    now = time.time()
    flt = {"alert_timestamp": {"start": {"gte": now - since_seconds(a.since)}}}
    if a.min_score is not None:
        flt["score"] = {"gte": a.min_score}
    if a.name:
        flt["alert_info_list"] = [{"alert_name": a.name}]
    return paged_gql(ALERTS_Q, "alerts", "alerts",
                     {"alert_filter": flt, "sort": [{"sort_by": "alert_timestamp.start", "sort_dir": "desc"}]}, a.limit)


def cmd_inv_detections(a):
    flt = {}
    if a.status:
        flt["detection_statuses"] = [a.status]
    if a.min_severity is not None:
        flt["severity"] = {"gte": a.min_severity}
    if a.sensor:
        flt["system_names"] = a.sensor
    return paged_gql(DETECTIONS_Q, "detections", "detections",
                     {"detection_filter": flt, "sort": [{"sort_by": "detection_id", "sort_dir": "desc"}]}, a.limit)


def cmd_inv_logs(a):
    span = since_seconds(a.since)
    if span > 48 * 3600:
        die("Investigator log jobs allow at most 48 hours between start_ts and end_ts")
    end = int(time.time())
    job = gql(CREATE_JOB_Q, {"query": a.query, "start_ts": end - span, "end_ts": end,
                             "result_size": min(a.result_size, 5000)}).get("createLogJob") or {}
    job_id = job.get("job_id")
    if not job_id:
        die(f"no job_id returned: {job}")
    events, offset, deadline = [], 0, time.time() + a.timeout
    while time.time() < deadline:
        r = gql(POLL_JOB_Q, {"job_id": job_id, "page_size": 200, "page_offset": offset}).get("pollLogJob") or {}
        batch = r.get("events") or []
        events.extend(batch)
        offset += len(batch)
        if r.get("done") and not batch:
            return {"job_id": job_id, "query": a.query, "events": events}
        time.sleep(2 if not batch else 0.5)  # docs recommend polling every 1-5 s; jobs expire after 90 s idle
    die(f"log job {job_id} not finished after {a.timeout}s (partial events: {len(events)})")


def main():
    p = argparse.ArgumentParser(description="Zeek / Corelight / Suricata data (read-only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, helptext in (("logs", "filter records from a Zeek/Corelight/Suricata log"),
                           ("top", "count values of a field")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("file", help="log path (.log, .json, .gz) or - for stdin")
        s.add_argument("--where", action="append", help="exact match field=value (repeatable)")
        s.add_argument("--contains", action="append", help="substring match field=value (repeatable)")
        s.add_argument("--limit", type=int, default=100)
        if name == "top":
            s.add_argument("--by", required=True, help="field to count, e.g. query, id.resp_h, alert.signature")

    s = sub.add_parser("beacon", help="beaconing candidates from conn.log")
    s.add_argument("file")
    s.add_argument("--min-count", type=int, default=20)
    s.add_argument("--max-cv", type=float, default=0.2)
    s.add_argument("--limit", type=int, default=50)

    s = sub.add_parser("inv-alerts", help="Investigator alerts (GraphQL alerts query)")
    s.add_argument("--since", default="24h")
    s.add_argument("--min-score", type=int)
    s.add_argument("--name", help="alert_name filter")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("inv-detections", help="Investigator detections (GraphQL detections query)")
    s.add_argument("--status", help="detection status, e.g. open")
    s.add_argument("--min-severity", type=int)
    s.add_argument("--sensor", action="append", help="system_names filter (repeatable)")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("inv-logs", help="Investigator log search (createLogJob + pollLogJob, LogScale syntax)")
    s.add_argument("query")
    s.add_argument("--since", default="1h", help="max 48h")
    s.add_argument("--result-size", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=120)

    a = p.parse_args()
    handlers = {"logs": cmd_logs, "top": cmd_top, "beacon": cmd_beacon, "inv-alerts": cmd_inv_alerts,
                "inv-detections": cmd_inv_detections, "inv-logs": cmd_inv_logs}
    try:
        result = handlers[a.cmd](a)
    except FileNotFoundError as e:
        die(f"file not found: {e.filename}")
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
