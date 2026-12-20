#!/usr/bin/env python3
"""wazuh_api.py - read-mostly CLI for the Wazuh manager API and Wazuh indexer, for AI agents.

Status:   NOT tested against a live tenant. Paths confirmed in the Wazuh 4.14.0 OpenAPI spec (2026-12).
          Index names are Wazuh 4.x (wazuh-alerts-4.x-*, wazuh-states-vulnerabilities-*); on 5.x pass --index.
Docs:     https://documentation.wazuh.com/current/user-manual/api/reference.html
          https://raw.githubusercontent.com/wazuh/wazuh/v4.14.0/api/api/spec/spec.yaml
Stdlib only (urllib, json, argparse). Python 3.8+.

Environment:
  WAZUH_API_URL           https://manager:55000
  WAZUH_API_USER / WAZUH_API_PASSWORD           manager API user (readonly role for reads)
  WAZUH_INDEXER_URL       https://indexer:9200 (alerts, search, vulns)
  WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD   indexer user with read on wazuh-alerts-*, wazuh-states-*
  WAZUH_CA_BUNDLE         optional CA file; WAZUH_INSECURE=1 disables TLS verification (lab only)

RBAC: reads need agent:read, syscollector:read, syscheck:read, sca:read, rules:read, manager:read.
`active-response` needs active-response:command (use a SEPARATE user) and only runs with
--execute AND --confirm equal to the --agents value. Without them it prints the request (dry run).

Output: JSON on stdout; errors on stderr; exit 1 on failure, 2 on usage error.
"""
import argparse
import base64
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
ALERTS_INDEX = "wazuh-alerts-4.x-*"
VULN_INDEX = "wazuh-states-vulnerabilities-*"
_TOKEN = None


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name):
    val = os.environ.get(name, "").strip()
    if not val:
        die(f"missing environment variable {name}", 2)
    return val


def ssl_ctx():
    if os.environ.get("WAZUH_INSECURE") == "1":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca = os.environ.get("WAZUH_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def basic(user_var, pass_var):
    raw = f"{env(user_var)}:{env(pass_var)}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def http(method, url, headers, body=None, raw_body=None):
    data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    delay = 2
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=ssl_ctx(), timeout=120) as resp:
                text = resp.read().decode()
                try:
                    return resp.status, json.loads(text or "{}")
                except json.JSONDecodeError:
                    return resp.status, text
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES - 1:
                wait = e.headers.get("Retry-After")
                time.sleep(int(wait) if wait and wait.isdigit() else delay)
                delay = min(delay * 2, 60)
                continue
            return e.code, e.read().decode(errors="replace")[:2000]
        except urllib.error.URLError as e:
            die(f"connection error {method} {url.split('?')[0]}: {e.reason}")
    die(f"giving up after {MAX_RETRIES} retries: {method} {url.split('?')[0]}")


def token(force=False):
    global _TOKEN
    if _TOKEN and not force:
        return _TOKEN
    url = env("WAZUH_API_URL").rstrip("/") + "/security/user/authenticate?raw=true"
    status, res = http("POST", url, {"Authorization": basic("WAZUH_API_USER", "WAZUH_API_PASSWORD")})
    if status != 200:
        die(f"authentication failed (HTTP {status}): {res}")
    _TOKEN = res.strip() if isinstance(res, str) else res.get("data", {}).get("token", "")
    if not _TOKEN:
        die("authentication returned no token")
    return _TOKEN


def api(method, path, params=None, body=None):
    url = env("WAZUH_API_URL").rstrip("/") + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    for attempt in range(2):
        hdrs = {"Authorization": "Bearer " + token(force=attempt > 0), "Accept": "application/json"}
        status, res = http(method, url, hdrs, body=body)
        if status == 401 and attempt == 0:
            continue  # JWT expired (default 900 s): re-authenticate once
        if status >= 400:
            die(f"HTTP {status} {method} {path}: {res}")
        return res
    die(f"unauthorized: {method} {path}")


def api_paged(path, params, limit, page=500):
    items, offset, total = [], 0, 0
    while len(items) < limit:
        p = dict(params or {})
        p.update({"offset": offset, "limit": min(page, limit - len(items))})
        data = api("GET", path, p).get("data", {})
        batch = data.get("affected_items", [])
        total = data.get("total_affected_items", 0)
        items.extend(batch)
        offset += len(batch)
        if not batch or offset >= total:
            break
    return {"total": total, "returned": len(items), "items": items[:limit]}


def indexer(index, body):
    url = env("WAZUH_INDEXER_URL").rstrip("/") + "/" + urllib.parse.quote(index, safe=",*") + "/_search"
    status, res = http("POST", url, {"Authorization": basic("WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"),
                                     "Accept": "application/json"}, body=body)
    if status >= 400:
        die(f"HTTP {status} indexer _search {index}: {res}")
    return res


def search_all(index, query, limit, sort_field="timestamp", source=None):
    """Pages with search_after (sort on time field + _id tiebreak is not allowed on all clusters, so
    we sort on time and doc id via _doc)."""
    hits, after = [], None
    while len(hits) < limit:
        body = {"size": min(1000, limit - len(hits)), "query": query,
                "sort": [{sort_field: "desc"}, {"_doc": "asc"}]}
        if source:
            body["_source"] = source
        if after:
            body["search_after"] = after
        res = indexer(index, body)
        batch = res.get("hits", {}).get("hits", [])
        hits.extend(batch)
        if not batch:
            break
        after = batch[-1].get("sort")
        if not after:
            break
    return [dict(_id=h.get("_id"), _index=h.get("_index"), **h.get("_source", {})) for h in hits[:limit]]


def since(s):
    if not re.fullmatch(r"\d+[smhd]", s or ""):
        die("--since must look like 30m, 24h or 7d", 2)
    return "now-" + s


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


# ---------------- subcommands ----------------

def cmd_alerts(a):
    f = [{"range": {"timestamp": {"gte": since(a.since)}}}, {"range": {"rule.level": {"gte": a.min_level}}}]
    if a.agent:
        f.append({"bool": {"should": [{"term": {"agent.name": a.agent}}, {"term": {"agent.id": a.agent}}],
                           "minimum_should_match": 1}})
    if a.rule_id:
        f.append({"term": {"rule.id": a.rule_id}})
    if a.group:
        f.append({"term": {"rule.groups": a.group}})
    src = None if a.full else ["timestamp", "id", "rule.id", "rule.level", "rule.description", "rule.groups",
                               "rule.mitre.id", "agent.id", "agent.name", "data.srcip", "data.srcuser",
                               "data.dstuser", "location", "full_log"]
    rows = search_all(a.index, {"bool": {"filter": f}}, a.limit, source=src)
    out({"index": a.index, "returned": len(rows), "alerts": rows})


def cmd_alert(a):
    q = {"bool": {"should": [{"ids": {"values": [a.alert_id]}}, {"term": {"id": a.alert_id}}],
                  "minimum_should_match": 1}}
    res = indexer(a.index, {"size": 1, "query": q})
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        die(f"alert {a.alert_id} not found in {a.index}")
    out(dict(_id=hits[0]["_id"], _index=hits[0].get("_index"), **hits[0].get("_source", {})))


def cmd_search(a):
    if a.dsl:
        try:
            body = json.loads(a.query)
        except json.JSONDecodeError as e:
            die(f"--dsl query is not valid JSON: {e}", 2)
        out(indexer(a.index, body))
        return
    q = {"bool": {"filter": [{"range": {"timestamp": {"gte": since(a.since)}}},
                             {"query_string": {"query": a.query, "analyze_wildcard": True}}]}}
    rows = search_all(a.index, q, a.limit)
    out({"index": a.index, "query": a.query, "returned": len(rows), "hits": rows})


def cmd_agents(a):
    params = {"status": a.status, "q": a.q, "search": a.search,
              "select": "id,name,ip,status,os.name,os.platform,os.version,version,group,lastKeepAlive,node_name"}
    out(api_paged("/agents", params, a.limit))


def cmd_agent(a):
    out(api("GET", "/agents", {"agents_list": a.agent_id}).get("data", {}))


INVENTORY = ("processes", "ports", "packages", "services", "users", "groups", "os", "hardware",
             "netaddr", "netiface", "netproto", "hotfixes")


def cmd_inventory(a):
    params = {"q": a.q, "search": a.search}
    if a.kind == "ports" and a.listening:
        params["state"] = "listening"
    out(api_paged(f"/syscollector/{urllib.parse.quote(a.agent_id)}/{a.kind}", params, a.limit))


def cmd_fim(a):
    params = {"file": a.file, "hash": a.hash, "q": a.q, "sort": "-date"}
    out(api_paged(f"/syscheck/{urllib.parse.quote(a.agent_id)}", params, a.limit))


def cmd_sca(a):
    aid = urllib.parse.quote(a.agent_id)
    if a.policy:
        out(api_paged(f"/sca/{aid}/checks/{urllib.parse.quote(a.policy)}", {"result": a.result}, a.limit))
    else:
        out(api_paged(f"/sca/{aid}", {}, a.limit))


def cmd_rules(a):
    params = {"level": a.level, "group": a.group, "mitre": a.mitre, "rule_ids": a.rule_ids, "search": a.search,
              "select": "id,level,description,groups,mitre,filename,status"}
    out(api_paged("/rules", params, a.limit))


def cmd_manager_logs(a):
    out(api_paged("/manager/logs", {"level": a.level, "tag": a.tag, "search": a.search}, a.limit))


def cmd_vulns(a):
    f = []
    if a.agent:
        f.append({"bool": {"should": [{"term": {"agent.id": a.agent}}, {"term": {"agent.name": a.agent}}],
                           "minimum_should_match": 1}})
    if a.severity:
        f.append({"terms": {"vulnerability.severity": a.severity.split(",")}})
    if a.cve:
        f.append({"term": {"vulnerability.id": a.cve}})
    q = {"bool": {"filter": f}} if f else {"match_all": {}}
    rows = search_all(a.index, q, a.limit, sort_field="vulnerability.score.base")
    out({"index": a.index, "returned": len(rows), "vulnerabilities": rows})


def cmd_active_response(a):
    if not re.fullmatch(r"\d{3,}(,\d{3,})*", a.agents or ""):
        die("--agents is required (comma-separated agent IDs, e.g. 003,007); 'all agents' is not allowed here", 2)
    body = {"command": a.command, "arguments": a.arg or []}
    data = {}
    if a.srcip:
        data["srcip"] = a.srcip
    if a.user:
        data["dstuser"] = a.user
    if data:
        body["alert"] = {"data": data}
    req = {"method": "PUT", "path": "/active-response", "params": {"agents_list": a.agents}, "body": body,
           "tier": "C"}
    if not a.execute or a.confirm != a.agents:
        req["status"] = "dry-run: add --execute --confirm <same agents list> after human approval"
        out(req)
        return
    res = api("PUT", "/active-response", {"agents_list": a.agents}, body=body)
    out({"status": "dispatched", "request": req, "response": res.get("data", res),
         "verify": "search alerts with rule.groups:active_response on the target agents"})


def main():
    p = argparse.ArgumentParser(description="Wazuh manager + indexer read-mostly CLI (stdlib only).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="alerts from the indexer")
    s.add_argument("--since", default="24h")
    s.add_argument("--min-level", type=int, default=0)
    s.add_argument("--agent", help="agent name or ID")
    s.add_argument("--rule-id")
    s.add_argument("--group", help="rule group, e.g. authentication_failed")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--index", default=ALERTS_INDEX)
    s.add_argument("--full", action="store_true")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="one alert by _id or id")
    s.add_argument("alert_id")
    s.add_argument("--index", default=ALERTS_INDEX)
    s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("search", help="Lucene query_string (or --dsl JSON body) on the indexer")
    s.add_argument("query")
    s.add_argument("--dsl", action="store_true", help="query is a full Query DSL JSON body")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--index", default=ALERTS_INDEX)
    s.set_defaults(fn=cmd_search)

    s = sub.add_parser("agents", help="list agents")
    s.add_argument("--status", choices=["active", "pending", "never_connected", "disconnected"])
    s.add_argument("--q", help="manager API filter, e.g. os.platform=windows")
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_agents)

    s = sub.add_parser("agent", help="one agent by ID")
    s.add_argument("agent_id")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("inventory", help="syscollector inventory for an agent")
    s.add_argument("agent_id")
    s.add_argument("kind", choices=INVENTORY)
    s.add_argument("--listening", action="store_true", help="ports: only listening")
    s.add_argument("--q")
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_inventory)

    s = sub.add_parser("fim", help="syscheck (FIM) database for an agent")
    s.add_argument("agent_id")
    s.add_argument("--file", help="full path")
    s.add_argument("--hash", help="md5, sha1 or sha256")
    s.add_argument("--q")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_fim)

    s = sub.add_parser("sca", help="SCA policies, or checks of one policy")
    s.add_argument("agent_id")
    s.add_argument("--policy")
    s.add_argument("--result", choices=["passed", "failed", "not applicable"])
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_sca)

    s = sub.add_parser("rules", help="list rules")
    s.add_argument("--level", help="e.g. 12 or 10-15")
    s.add_argument("--group")
    s.add_argument("--mitre", help="technique ID, e.g. T1110")
    s.add_argument("--rule-ids")
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("manager-logs", help="manager ossec.log entries")
    s.add_argument("--level", choices=["critical", "debug", "debug2", "error", "info", "warning"])
    s.add_argument("--tag")
    s.add_argument("--search")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_manager_logs)

    s = sub.add_parser("vulns", help="vulnerability state from the indexer")
    s.add_argument("--agent")
    s.add_argument("--severity", help="comma list: Critical,High,Medium,Low")
    s.add_argument("--cve")
    s.add_argument("--limit", type=int, default=200)
    s.add_argument("--index", default=VULN_INDEX)
    s.set_defaults(fn=cmd_vulns)

    s = sub.add_parser("active-response", help="TIER C: run an active response on named agents")
    s.add_argument("--agents", required=True, help="comma-separated agent IDs (never all)")
    s.add_argument("--command", required=True, help="AR command, or !script-name, e.g. !firewall-drop")
    s.add_argument("--arg", action="append", help="extra argument (repeatable)")
    s.add_argument("--srcip", help="alert.data.srcip for block commands")
    s.add_argument("--user", help="alert.data.dstuser for disable-account")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal --agents")
    s.set_defaults(fn=cmd_active_response)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
