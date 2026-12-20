#!/usr/bin/env python3
"""elastic_security_api.py - read-mostly CLI for Elastic Security (Kibana + Elasticsearch) for AI agents.

Status:   NOT tested against a live tenant. Endpoints from the official Kibana/Elasticsearch API docs (2026-12).
Docs:     https://www.elastic.co/docs/api/doc/kibana
          https://www.elastic.co/docs/api/doc/kibana/group/endpoint-security-detections-api
          https://www.elastic.co/docs/api/doc/kibana/group/endpoint-security-endpoint-management-api
          https://www.elastic.co/docs/api/doc/kibana/group/endpoint-cases
Stdlib only (urllib, json, argparse). Python 3.8+.

Environment:
  KIBANA_URL          e.g. https://my-deploy.kb.eu-west-1.aws.elastic-cloud.com
  ES_URL              Elasticsearch URL (needed for `esql` and `eql`)
  ELASTIC_API_KEY     encoded API key (Authorization: ApiKey <value>)
  ELASTIC_SPACE       optional Kibana space id (default: default space)
  ELASTIC_CA_BUNDLE   optional CA file; ELASTIC_INSECURE=1 disables TLS verification (lab only)

Privileges: read key = index read/view_index_metadata on logs-* and .alerts-security.alerts-*, Kibana Security read,
Cases read. Response subcommands (isolate, release, kill-process) need a SEPARATE key with Host Isolation /
Process Operations sub-feature privileges, and run only with --execute AND --confirm <endpoint_id>.

Output: JSON on stdout; errors on stderr; exit code 1 on failure, 2 on usage error.
"""
import argparse
import json
import os
import re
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


def env(name, required=True):
    val = os.environ.get(name, "").strip()
    if required and not val:
        die(f"missing environment variable {name}", 2)
    return val


def ssl_ctx():
    if os.environ.get("ELASTIC_INSECURE") == "1":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca = os.environ.get("ELASTIC_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def parse_since(s):
    """'24h', '7d', '30m' -> Elasticsearch date math 'now-24h'."""
    m = re.fullmatch(r"(\d+)([smhd])", s or "")
    if not m:
        die("--since must look like 30m, 24h or 7d", 2)
    return f"now-{m.group(1)}{m.group(2)}"


def request(method, base, path, params=None, body=None, kibana=True):
    url = base.rstrip("/") + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    headers = {
        "Authorization": "ApiKey " + env("ELASTIC_API_KEY"),
        "Accept": "application/json",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if kibana and method != "GET":
        headers["kbn-xsrf"] = "true"
    delay = 2
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=ssl_ctx(), timeout=120) as resp:
                raw = resp.read().decode() or "{}"
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES - 1:
                wait = e.headers.get("Retry-After")
                time.sleep(int(wait) if wait and wait.isdigit() else delay)
                delay = min(delay * 2, 60)
                continue
            detail = e.read().decode(errors="replace")[:2000]
            die(f"HTTP {e.code} {method} {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"connection error {method} {path}: {e.reason}")
    die(f"giving up after {MAX_RETRIES} retries: {method} {path}")


def kbn(method, path, params=None, body=None):
    base = env("KIBANA_URL")
    space = os.environ.get("ELASTIC_SPACE", "").strip()
    if space and space != "default":
        path = f"/s/{urllib.parse.quote(space)}{path}"
    return request(method, base, path, params, body, kibana=True)


def es(method, path, params=None, body=None):
    return request(method, env("ES_URL"), path, params, body, kibana=False)


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


# ---------------- read subcommands ----------------

def cmd_alerts(a):
    filters = [{"range": {"@timestamp": {"gte": parse_since(a.since)}}}]
    if a.status:
        filters.append({"term": {"kibana.alert.workflow_status": a.status}})
    if a.severity:
        filters.append({"terms": {"kibana.alert.severity": a.severity.split(",")}})
    if a.host:
        filters.append({"term": {"host.name": a.host}})
    body = {"size": min(a.limit, 10000), "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": filters}}}
    if not a.full:
        body["_source"] = ["@timestamp", "kibana.alert.uuid", "kibana.alert.rule.name", "kibana.alert.severity",
                           "kibana.alert.risk_score", "kibana.alert.workflow_status", "host.name", "user.name",
                           "process.name", "process.command_line", "process.entity_id",
                           "kibana.alert.rule.threat"]
    res = kbn("POST", "/api/detection_engine/signals/search", body=body)
    hits = res.get("hits", {}).get("hits", [])
    out({"total": res.get("hits", {}).get("total"), "returned": len(hits),
         "alerts": [dict(_id=h.get("_id"), **h.get("_source", {})) for h in hits]})


def cmd_alert(a):
    body = {"size": 1, "query": {"bool": {"should": [
        {"term": {"kibana.alert.uuid": a.alert_id}}, {"ids": {"values": [a.alert_id]}}],
        "minimum_should_match": 1}}}
    res = kbn("POST", "/api/detection_engine/signals/search", body=body)
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        die(f"alert {a.alert_id} not found")
    out(dict(_id=hits[0].get("_id"), _index=hits[0].get("_index"), **hits[0].get("_source", {})))


def paged_kibana(path, params, page_key, size_key, items_key, limit, page_size, start_page=1):
    items, page, total = [], start_page, 0
    while len(items) < limit:
        p = dict(params)
        p[page_key] = page
        p[size_key] = min(page_size, limit - len(items))
        res = kbn("GET", path, params=p)
        batch = res.get(items_key) or []
        items.extend(batch)
        total = res.get("total", 0)
        if not batch or len(items) >= total:
            break
        page += 1
    return {"total": total, "returned": len(items), items_key: items[:limit]}


def cmd_rules(a):
    params = {"sort_field": "updated_at", "sort_order": "desc"}
    if a.filter:
        params["filter"] = a.filter
    out(paged_kibana("/api/detection_engine/rules/_find", params, "page", "per_page", "data", a.limit, 100))


def cmd_hosts(a):
    params = {"hostStatuses": a.status.split(",")}
    if a.kuery:
        params["kuery"] = a.kuery
    out(paged_kibana("/api/endpoint/metadata", params, "page", "pageSize", "data", a.limit, 100))


def cmd_host(a):
    out(kbn("GET", f"/api/endpoint/metadata/{urllib.parse.quote(a.endpoint_id)}"))


def cmd_cases(a):
    params = {"sortField": "createdAt", "sortOrder": "desc", "owner": "securitySolution"}
    if a.status:
        params["status"] = a.status
    if a.search:
        params["search"] = a.search
    out(paged_kibana("/api/cases/_find", params, "page", "perPage", "cases", a.limit, 100))


def cmd_case(a):
    out(kbn("GET", f"/api/cases/{urllib.parse.quote(a.case_id)}"))


def cmd_actions(a):
    params = {"page": 1, "pageSize": min(a.limit, 100)}
    if a.endpoint_id:
        params["agentIds"] = a.endpoint_id
    out(kbn("GET", "/api/endpoint/action", params=params))


def cmd_action(a):
    out(kbn("GET", f"/api/endpoint/action/{urllib.parse.quote(a.action_id)}"))


def cmd_esql(a):
    res = es("POST", "/_query", params={"format": "json"}, body={"query": a.query})
    cols = [c.get("name") for c in res.get("columns", [])]
    rows = [dict(zip(cols, v)) for v in res.get("values", [])]
    out({"columns": res.get("columns", []), "returned": len(rows), "rows": rows})


def cmd_eql(a):
    body = {"query": a.query, "size": min(a.limit, 10000)}
    if a.since:
        body["filter"] = {"range": {"@timestamp": {"gte": parse_since(a.since)}}}
    idx = urllib.parse.quote(a.index, safe=",*")
    res = es("POST", f"/{idx}/_eql/search", body=body)
    out(res.get("hits", res))


# ---------------- response subcommands (tier C) ----------------

def gated(a, path, body):
    preview = {"method": "POST", "path": path, "body": body, "tier": "C"}
    if not a.execute or a.confirm != a.endpoint_id:
        preview["status"] = "dry-run: add --execute --confirm <endpoint_id> after human approval"
        out(preview)
        return
    res = kbn("POST", path, body=body)
    out({"status": "submitted", "request": preview, "response": res,
         "verify": "poll: action <action_id> until completed"})


def response_body(a, extra=None):
    if not a.comment:
        die("--comment is required for response actions (ticket / approver)", 2)
    body = {"endpoint_ids": [a.endpoint_id], "comment": a.comment}
    if a.case_id:
        body["case_ids"] = [a.case_id]
    if a.agent_type:
        body["agent_type"] = a.agent_type
    if extra:
        body["parameters"] = extra
    return body


def cmd_isolate(a):
    gated(a, "/api/endpoint/action/isolate", response_body(a))


def cmd_release(a):
    gated(a, "/api/endpoint/action/unisolate", response_body(a))


def cmd_kill(a):
    if bool(a.pid) == bool(a.entity_id):
        die("give exactly one of --pid or --entity-id", 2)
    params = {"pid": a.pid} if a.pid else {"entity_id": a.entity_id}
    gated(a, "/api/endpoint/action/kill_process", response_body(a, params))


def main():
    p = argparse.ArgumentParser(description="Elastic Security read-mostly API CLI (stdlib only).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="search detection alerts")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--status", choices=["open", "acknowledged", "closed"])
    s.add_argument("--severity", help="comma list: low,medium,high,critical")
    s.add_argument("--host")
    s.add_argument("--full", action="store_true", help="return full _source")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="get one alert by kibana.alert.uuid or _id")
    s.add_argument("alert_id")
    s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("rules", help="find detection rules")
    s.add_argument("--filter", help="KQL on alert.attributes.*, e.g. 'alert.attributes.enabled: true'")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("hosts", help="list Elastic Defend endpoints")
    s.add_argument("--kuery", help="KQL, e.g. united.endpoint.host.os.name : 'Windows'")
    s.add_argument("--status", default="healthy,offline,updating,inactive")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_hosts)

    s = sub.add_parser("host", help="endpoint metadata by endpoint id")
    s.add_argument("endpoint_id")
    s.set_defaults(fn=cmd_host)

    s = sub.add_parser("cases", help="find security cases")
    s.add_argument("--status", choices=["open", "in-progress", "closed"])
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_cases)

    s = sub.add_parser("case", help="get a case")
    s.add_argument("case_id")
    s.set_defaults(fn=cmd_case)

    s = sub.add_parser("actions", help="list endpoint response actions (audit)")
    s.add_argument("--endpoint-id")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(fn=cmd_actions)

    s = sub.add_parser("action", help="get one response action (status/output)")
    s.add_argument("action_id")
    s.set_defaults(fn=cmd_action)

    s = sub.add_parser("esql", help="run an ES|QL query (needs ES_URL)")
    s.add_argument("query")
    s.set_defaults(fn=cmd_esql)

    s = sub.add_parser("eql", help="run an EQL query (needs ES_URL)")
    s.add_argument("index", help="index pattern, e.g. logs-endpoint.events.*")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_eql)

    for name, fn, hlp in (("isolate", cmd_isolate, "TIER C: isolate host"),
                          ("release", cmd_release, "TIER C: release host from isolation"),
                          ("kill-process", cmd_kill, "TIER C: kill a process")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("endpoint_id")
        s.add_argument("--comment", help="ticket and approver (required)")
        s.add_argument("--case-id")
        s.add_argument("--agent-type", choices=["endpoint", "sentinel_one", "crowdstrike",
                                                "microsoft_defender_endpoint"])
        if name == "kill-process":
            s.add_argument("--pid", type=int)
            s.add_argument("--entity-id")
        s.add_argument("--execute", action="store_true", help="actually send the request")
        s.add_argument("--confirm", help="must equal endpoint_id")
        s.set_defaults(fn=fn)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
