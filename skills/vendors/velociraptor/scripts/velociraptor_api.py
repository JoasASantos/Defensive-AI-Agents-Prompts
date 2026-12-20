#!/usr/bin/env python3
"""velociraptor_api.py: read-mostly helper for AI agents working with a Velociraptor server.

Status: NOT TESTED against a live server. Review before use.

How it works
  Velociraptor's supported public API is gRPC (the GUI REST API is internal and unstable). To stay
  standard-library only, this script drives the official `velociraptor` binary in API-client mode:
      velociraptor --api_config $VELOCIRAPTOR_API_CONFIG query "<VQL>" --format jsonl
  Docs: https://docs.velociraptor.app/docs/server_automation/server_api/
        https://docs.velociraptor.app/vql_reference/server/

Environment
  VELOCIRAPTOR_API_CONFIG  path to api.config.yaml (created with `config api_client`). Required.
  VELOCIRAPTOR_BIN         path to the velociraptor binary (default: "velociraptor" on PATH).

Required roles
  Read subcommands: reader + api. `collect` needs investigator + api. `quarantine` (tier C) needs
  investigator + api and should use a SEPARATE api config. Never use an administrator identity.

Safety
  Read-only by default. `collect` and `quarantine` only print the VQL they would run unless BOTH
  --execute and --confirm <client_id> are given. `query` refuses state-changing VQL functions.
  Pagination: gRPC streams rows; use --limit. HTTP 429 does not apply; transient failures are retried.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

CLIENT_RE = re.compile(r"^(C\.[0-9a-fA-F]{8,32}|server)$")
FLOW_RE = re.compile(r"^F\.[A-Za-z0-9]{4,40}$")
HUNT_RE = re.compile(r"^H\.[A-Za-z0-9]{4,40}$")
ARTIFACT_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*(/[A-Za-z0-9_ ]+)?$")
SEARCH_RE = re.compile(r"^[A-Za-z0-9_.:*\- ]{1,128}$")
PARAM_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")

# VQL functions/plugins that change state or execute code. `query` refuses them.
WRITE_VQL = re.compile(
    r"\b(collect_client|hunt|hunt_add|hunt_update|hunt_delete|cancel_flow|client_delete|label|execve|"
    r"rm|file_store_delete|user_create|user_delete|user_grant|server_set_metadata|client_set_metadata|"
    r"artifact_set|artifact_delete|notebook_update|create_flow_download|create_hunt_download|"
    r"set_client_monitoring|set_server_monitoring|upload|write_csv|write_jsonl|copy)\s*\(",
    re.IGNORECASE,
)


def die(msg, code=2):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def vql_str(value):
    """Quote a validated value as a VQL string literal."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def run_vql(vql, timeout=300, retries=2):
    cfg = os.environ.get("VELOCIRAPTOR_API_CONFIG")
    if not cfg:
        die("VELOCIRAPTOR_API_CONFIG is not set (path to api.config.yaml)")
    binary = os.environ.get("VELOCIRAPTOR_BIN", "velociraptor")
    cmd = [binary, "--api_config", cfg, "query", vql, "--format", "jsonl"]
    last_err = ""
    for attempt in range(retries + 1):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            die("velociraptor binary not found; set VELOCIRAPTOR_BIN")
        except subprocess.TimeoutExpired:
            last_err = "timeout after %ss" % timeout
            continue
        if proc.returncode == 0:
            rows = []
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    rows.append({"_raw": line})
            return rows
        last_err = (proc.stderr or proc.stdout).strip()[-2000:]
        if "Unavailable" in last_err or "connection" in last_err.lower():
            time.sleep(2 ** attempt * 2)
            continue
        break
    die("VQL failed: %s" % last_err, 1)


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def check(regex, value, label):
    if not regex.match(value or ""):
        die("invalid %s: %r" % (label, value))
    return value


def parse_params(pairs):
    params = {}
    for p in pairs or []:
        if "=" not in p:
            die("parameter must be KEY=VALUE: %r" % p)
        k, v = p.split("=", 1)
        check(PARAM_KEY_RE, k, "parameter name")
        params[k] = v
    return params


def dict_vql(params):
    if not params:
        return "dict()"
    return "dict(" + ", ".join("%s=%s" % (k, vql_str(v)) for k, v in params.items()) + ")"


# ---------------- read subcommands ----------------
def cmd_clients(a):
    search = check(SEARCH_RE, a.search, "search") if a.search else "all"
    vql = ("SELECT client_id, os_info.fqdn AS fqdn, os_info.system AS os, os_info.release AS release, "
           "labels, last_ip, timestamp(epoch=last_seen_at) AS last_seen "
           "FROM clients(search=%s) LIMIT %d" % (vql_str(search), a.limit))
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_client(a):
    cid = check(CLIENT_RE, a.client_id, "client_id")
    vql = "SELECT * FROM clients(client_id=%s)" % vql_str(cid)
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_flows(a):
    cid = check(CLIENT_RE, a.client_id, "client_id")
    vql = ("SELECT session_id, request.artifacts AS artifacts, state, "
           "timestamp(epoch=create_time) AS created, total_collected_rows "
           "FROM flows(client_id=%s) LIMIT %d" % (vql_str(cid), a.limit))
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_flow_results(a):
    cid = check(CLIENT_RE, a.client_id, "client_id")
    fid = check(FLOW_RE, a.flow_id, "flow_id")
    art = check(ARTIFACT_RE, a.artifact, "artifact")
    vql = "SELECT * FROM source(client_id=%s, flow_id=%s, artifact=%s) LIMIT %d" % (
        vql_str(cid), vql_str(fid), vql_str(art), a.limit)
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_hunts(a):
    vql = ("SELECT hunt_id, hunt_description, state, artifacts, "
           "timestamp(epoch=create_time) AS created, stats FROM hunts() LIMIT %d" % a.limit)
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_hunt_results(a):
    hid = check(HUNT_RE, a.hunt_id, "hunt_id")
    art = check(ARTIFACT_RE, a.artifact, "artifact")
    vql = "SELECT * FROM hunt_results(hunt_id=%s, artifact=%s) LIMIT %d" % (vql_str(hid), vql_str(art), a.limit)
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_artifacts(a):
    name = check(SEARCH_RE, a.name_regex, "name regex") if a.name_regex else "."
    vql = ("SELECT name, type, description FROM artifact_definitions() "
           "WHERE name =~ %s LIMIT %d" % (vql_str(name), a.limit))
    emit({"query": vql, "rows": run_vql(vql)})


def cmd_query(a):
    if WRITE_VQL.search(a.vql):
        die("query contains a state-changing or code-executing VQL function; use `collect` or the console")
    vql = a.vql if re.search(r"\bLIMIT\s+\d+", a.vql, re.IGNORECASE) else "%s LIMIT %d" % (a.vql, a.limit)
    emit({"query": vql, "rows": run_vql(vql, timeout=a.timeout)})


# ---------------- gated subcommands ----------------
def gated(a, cid, vql, tier, description):
    plan = {"action": description, "tier": tier, "client_id": cid, "vql": vql}
    if not (a.execute and a.confirm == cid):
        plan["status"] = "dry-run: pass --execute --confirm %s to run (requires approval)" % cid
        emit(plan)
        return
    plan["status"] = "executed"
    plan["rows"] = run_vql(vql)
    emit(plan)


def cmd_collect(a):
    cid = check(CLIENT_RE, a.client_id, "client_id")
    art = check(ARTIFACT_RE, a.artifact, "artifact")
    env = dict_vql(parse_params(a.param))
    vql = ("SELECT collect_client(client_id=%s, artifacts=%s, env=%s, timeout=%d, cpu_limit=%d) AS flow FROM scope()"
           % (vql_str(cid), vql_str(art), env, a.timeout, a.cpu_limit))
    gated(a, cid, vql, "R (runs code on endpoint)", "collect %s" % art)


def cmd_quarantine(a):
    cid = check(CLIENT_RE, a.client_id, "client_id")
    art = "Windows.Remediation.Quarantine" if a.os == "windows" else "Linux.Remediation.Quarantine"
    env = "dict(RemovePolicy='Y')" if a.release else "dict()"
    vql = "SELECT collect_client(client_id=%s, artifacts=%s, env=%s, urgent=TRUE) AS flow FROM scope()" % (
        vql_str(cid), vql_str(art), env)
    gated(a, cid, vql, "C", ("release quarantine" if a.release else "network-quarantine") + " via " + art)


def main():
    p = argparse.ArgumentParser(description="Velociraptor read-mostly helper (wraps velociraptor --api_config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("clients", help="search clients (host:NAME*, label:X)")
    s.add_argument("--search", default="")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(f=cmd_clients)

    s = sub.add_parser("client", help="full client record")
    s.add_argument("client_id")
    s.set_defaults(f=cmd_client)

    s = sub.add_parser("flows", help="collections on a client")
    s.add_argument("client_id")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(f=cmd_flows)

    s = sub.add_parser("flow-results", help="rows of one artifact in a flow")
    s.add_argument("client_id")
    s.add_argument("flow_id")
    s.add_argument("--artifact", required=True)
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(f=cmd_flow_results)

    s = sub.add_parser("hunts", help="list hunts")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(f=cmd_hunts)

    s = sub.add_parser("hunt-results", help="rows from a hunt")
    s.add_argument("hunt_id")
    s.add_argument("--artifact", required=True)
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(f=cmd_hunt_results)

    s = sub.add_parser("artifacts", help="list artifact definitions")
    s.add_argument("--name-regex", default="")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(f=cmd_artifacts)

    s = sub.add_parser("query", help="run a read-only server-side VQL query")
    s.add_argument("vql")
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("--timeout", type=int, default=300)
    s.set_defaults(f=cmd_query)

    s = sub.add_parser("collect", help="launch an artifact collection (gated)")
    s.add_argument("client_id")
    s.add_argument("artifact")
    s.add_argument("--param", action="append", help="KEY=VALUE artifact parameter (repeatable)")
    s.add_argument("--timeout", type=int, default=600)
    s.add_argument("--cpu-limit", type=int, default=50)
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    s.set_defaults(f=cmd_collect)

    s = sub.add_parser("quarantine", help="network-quarantine or release a client (tier C, gated)")
    s.add_argument("client_id")
    s.add_argument("--os", choices=["windows", "linux"], required=True)
    s.add_argument("--release", action="store_true")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="")
    s.set_defaults(f=cmd_quarantine)

    a = p.parse_args()
    if hasattr(a, "limit") and not (0 < a.limit <= 100000):
        die("--limit must be between 1 and 100000")
    a.f(a)


if __name__ == "__main__":
    main()
