#!/usr/bin/env python3
"""ServiceNow SecOps (Security Incident Response) / ITSM read-mostly helper via the Table API.

Status: NOT tested against a live instance. Endpoint: Table API, official docs (checked 2026-12):
  https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html
Table names (sn_si_incident, ...) vary by plugin version: confirm on your instance (sys_db_object).
Python 3 standard library only.

Environment:
  SN_INSTANCE_URL       https://<instance>.service-now.com
  SN_USERNAME / SN_PASSWORD     basic auth for a read-only integration user, OR
  SN_ACCESS_TOKEN               OAuth bearer token (preferred; obtain via /oauth_token.do outside this script)
  SN_RESPONSE_USERNAME / SN_RESPONSE_PASSWORD / SN_RESPONSE_ACCESS_TOKEN   optional separate writer creds
Roles: read ACLs on the tables used (e.g. sn_si.read / sn_si.analyst for SIR: TODO-verify on your instance).

Read subcommands:
  incidents [--table sn_si_incident] [--query ENCODED] [--since 24h] [--active] [--limit 100]
  incident <number|sys_id> [--table sn_si_incident]
  journal <sys_id>                 work notes and comments (sys_journal_field)
  user <user_name>                 sys_user record
  ci <name>                        cmdb_ci record(s) by name
  table <table> --query ENCODED    any table (read)
Gated (dry-run unless --execute --confirm <sys_id>):
  work-note <sys_id> "<text>" [--table sn_si_incident]   tier R* (adds a work note via PATCH)
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_FIELDS = ("sys_id,number,short_description,state,substate,priority,severity,risk_score,category,subcategory,"
                  "assigned_to,assignment_group,opened_at,closed_at,sys_created_on,sys_updated_on,cmdb_ci,affected_user,"
                  "mitre_technique,mitre_tactic,business_criticality,contact_type")


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def auth_header(response=False):
    pfx = "SN_RESPONSE_" if response else "SN_"
    token = os.environ.get(pfx + "ACCESS_TOKEN")
    user, pwd = os.environ.get(pfx + "USERNAME"), os.environ.get(pfx + "PASSWORD")
    if token:
        return "Bearer " + token
    if user and pwd:
        return "Basic " + base64.b64encode(("%s:%s" % (user, pwd)).encode()).decode()
    if response:
        return auth_header(False)
    die("Set SN_ACCESS_TOKEN or SN_USERNAME/SN_PASSWORD")


def call(method, path, params=None, body=None, response=False, retries=6):
    base = os.environ.get("SN_INSTANCE_URL", "").rstrip("/")
    if not base:
        die("Set SN_INSTANCE_URL")
    url = base + path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", auth_header(response))
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}, r.headers
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503) and attempt < retries - 1:
                time.sleep(min(int(float(e.headers.get("Retry-After", 0) or 2 ** attempt)), 120))
                continue
            die("HTTP %s on %s %s: %s" % (e.code, method, path, e.read()[:500].decode(errors="replace")))
        except urllib.error.URLError as e:
            die("Connection error: %s" % e.reason)
    die("Retries exhausted")


def table_read(table, query, limit, fields=None, page=100):
    out, offset = [], 0
    while len(out) < limit:
        size = min(page, limit - len(out))
        params = {"sysparm_query": query or "", "sysparm_limit": size, "sysparm_offset": offset,
                  "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"}
        if fields:
            params["sysparm_fields"] = fields
        res, headers = call("GET", "/api/now/table/%s" % table, params)
        batch = res.get("result") or []
        out.extend(batch)
        if len(batch) < size or 'rel="next"' not in (headers.get("Link") or ""):
            break
        offset += size
    return out


def since_clause(s):
    n, unit = int(s[:-1]), s[-1]
    fn = {"m": "minutesAgoStart", "h": "hoursAgoStart", "d": "daysAgoStart"}.get(unit)
    if not fn:
        die("--since must look like 30m, 24h or 7d")
    return "sys_created_on>=javascript:gs.%s(%d)" % (fn, n)


def main():
    p = argparse.ArgumentParser(description="ServiceNow SecOps/ITSM Table API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("incidents")
    s.add_argument("--table", default="sn_si_incident")
    s.add_argument("--query", default="")
    s.add_argument("--since")
    s.add_argument("--active", action="store_true")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("incident")
    s.add_argument("id")
    s.add_argument("--table", default="sn_si_incident")
    sub.add_parser("journal").add_argument("sys_id")
    sub.add_parser("user").add_argument("user_name")
    sub.add_parser("ci").add_argument("name")
    s = sub.add_parser("table")
    s.add_argument("table")
    s.add_argument("--query", default="")
    s.add_argument("--fields")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("work-note")
    s.add_argument("sys_id")
    s.add_argument("text")
    s.add_argument("--table", default="sn_si_incident")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    a = p.parse_args()

    if a.cmd == "incidents":
        parts = [q for q in (a.query, since_clause(a.since) if a.since else "", "active=true" if a.active else "") if q]
        out = table_read(a.table, "^".join(parts) + "^ORDERBYDESCsys_created_on", a.limit,
                         DEFAULT_FIELDS if a.table.startswith("sn_si") else None)
    elif a.cmd == "incident":
        q = ("sys_id=%s" if len(a.id) == 32 and a.id.isalnum() else "number=%s") % a.id
        out = table_read(a.table, q, 1)
    elif a.cmd == "journal":
        out = table_read("sys_journal_field", "element_id=%s^ORDERBYsys_created_on" % a.sys_id, 500,
                         "sys_created_on,sys_created_by,element,value")
    elif a.cmd == "user":
        out = table_read("sys_user", "user_name=%s" % a.user_name, 5,
                         "sys_id,user_name,name,email,title,department,manager,active,locked_out,last_login_time,vip")
    elif a.cmd == "ci":
        out = table_read("cmdb_ci", "name=%s" % a.name, 10,
                         "sys_id,name,sys_class_name,ip_address,os,owned_by,managed_by,support_group,business_criticality,environment,operational_status")
    elif a.cmd == "table":
        out = table_read(a.table, a.query, a.limit, a.fields)
    else:
        out = {"action": "servicenow.work_note", "tier": "R*", "table": a.table, "sys_id": a.sys_id, "text": a.text}
        if a.execute and a.confirm == a.sys_id:
            res, _ = call("PATCH", "/api/now/table/%s/%s" % (a.table, a.sys_id), body={"work_notes": a.text}, response=True)
            out["result"] = res.get("result", res)
        else:
            out.update(dry_run=True, note="Not posted. Re-run with --execute --confirm %s." % a.sys_id)
    json.dump(out, sys.stdout, indent=2, default=str)
    print()


if __name__ == "__main__":
    main()
