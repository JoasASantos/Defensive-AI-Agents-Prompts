#!/usr/bin/env python3
"""PAN-OS / Panorama XML API helper for blue-team agents (standard library only).

Status: NOT tested against a live firewall or Panorama. Validate in a lab first.
Docs:   https://docs.paloaltonetworks.com/ngfw/api
        Retrieve Logs:  .../pan-os-xml-api-request-types-and-actions/retrieve-logs
        User-ID / DAG:  .../pan-os-xml-api-use-cases/apply-user-id-mapping-and-populate-dynamic-address-groups-api

Environment:
  PANOS_HOST               firewall or Panorama management hostname (required)
  PANOS_API_KEY            read-only admin API key (tier R commands)
  PANOS_RESPONSE_API_KEY   admin key with XML API "User-ID Agent" only (tier C tag-ip); falls back to nothing
  PANOS_TARGET             optional managed-firewall serial when talking to Panorama
  PANOS_CA_BUNDLE          optional CA file for a private management certificate
  PANOS_INSECURE=1         disable TLS verification (lab only; prints a warning)

Required roles: read key = read-only admin with XML API Log/Configuration/Operational Requests;
response key = XML API User-ID Agent only. Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Read-only by default: tag-ip only prints the request unless --execute and --confirm <ip> are given.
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
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr, escape

LOG_TYPES = ["traffic", "threat", "config", "system", "hipmatch", "globalprotect", "wildfire", "url", "data",
             "corr", "corr-detail", "corr-categ", "userid", "auth", "gtp", "external", "iptag", "decryption"]


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def ssl_context():
    if os.environ.get("PANOS_INSECURE") == "1":
        print("WARNING: TLS verification disabled (PANOS_INSECURE=1)", file=sys.stderr)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca = os.environ.get("PANOS_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def xml_to_obj(elem):
    """Convert an XML element to plain JSON-friendly data."""
    node = {}
    if elem.attrib:
        node.update({"@" + k: v for k, v in elem.attrib.items()})
    children = list(elem)
    if children:
        for child in children:
            val = xml_to_obj(child)
            if child.tag in node:
                if not isinstance(node[child.tag], list):
                    node[child.tag] = [node[child.tag]]
                node[child.tag].append(val)
            else:
                node[child.tag] = val
    text = (elem.text or "").strip()
    if text:
        if node:
            node["#text"] = text
        else:
            return text
    return node if node else None


class PanOS:
    def __init__(self, key_env="PANOS_API_KEY"):
        self.host = os.environ.get("PANOS_HOST") or die("PANOS_HOST is not set")
        self.key = os.environ.get(key_env) or die(f"{key_env} is not set")
        self.target = os.environ.get("PANOS_TARGET")
        self.ctx = ssl_context()

    def call(self, params, method="GET", retries=5):
        params = dict(params)
        if self.target and "target" not in params:
            params["target"] = self.target
        url = f"https://{self.host}/api/"
        data = None
        if method == "GET":
            url += "?" + urllib.parse.urlencode(params)
        else:
            data = urllib.parse.urlencode(params).encode()
        delay = 2
        for attempt in range(retries):
            req = urllib.request.Request(url, data=data, method=method, headers={"X-PAN-KEY": self.key})
            try:
                with urllib.request.urlopen(req, context=self.ctx, timeout=120) as resp:
                    body = resp.read()
                break
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < retries - 1:
                    wait = int(e.headers.get("Retry-After") or delay)
                    print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    delay = min(delay * 2, 60)
                    continue
                die(f"HTTP {e.code}: {e.read()[:500].decode(errors='replace')}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        root = ET.fromstring(body)
        if root.get("status") != "success":
            die("PAN-OS error: " + json.dumps(xml_to_obj(root))[:1000])
        return root


def cmd_logs(api, a):
    if a.type not in LOG_TYPES:
        die(f"unknown log type {a.type}; choose from {LOG_TYPES}")
    page = max(1, min(a.page_size, 5000))
    out, skip = [], 0
    while len(out) < a.max:
        params = {"type": "log", "log-type": a.type, "nlogs": str(min(page, a.max - len(out))),
                  "skip": str(skip), "dir": a.dir}
        if a.query:
            params["query"] = a.query
        root = api.call(params)
        job = root.findtext("./result/job")
        if not job:
            die("no job id returned")
        entries = None
        for _ in range(a.wait):
            r = api.call({"type": "log", "action": "get", "job-id": job})
            status = r.findtext("./result/job/status")
            if status == "FIN":
                entries = r.findall("./result/log/logs/entry")
                break
            time.sleep(1)
        if entries is None:
            api.call({"type": "log", "action": "finish", "job-id": job})
            die(f"log job {job} did not finish within {a.wait}s")
        out.extend(xml_to_obj(e) for e in entries)
        if len(entries) < int(params["nlogs"]):
            break
        skip += len(entries)
    print(json.dumps({"log_type": a.type, "query": a.query, "count": len(out), "entries": out}, indent=2))


def vsys_xpath(vsys):
    return f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{vsys}']"


def cmd_rules(api, a):
    if a.device_group:
        base = f"/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{a.device_group}']"
        result = {}
        for rb in ("pre-rulebase", "post-rulebase"):
            r = api.call({"type": "config", "action": a.action, "xpath": f"{base}/{rb}/security/rules"})
            result[rb] = xml_to_obj(r.find("./result"))
        print(json.dumps(result, indent=2))
        return
    r = api.call({"type": "config", "action": a.action, "xpath": vsys_xpath(a.vsys) + "/rulebase/security/rules"})
    print(json.dumps(xml_to_obj(r.find("./result")), indent=2))


def cmd_config(api, a):
    r = api.call({"type": "config", "action": a.action, "xpath": a.xpath})
    print(json.dumps(xml_to_obj(r.find("./result")), indent=2))


def cmd_op(api, a):
    cmd = a.cmd.strip()
    if not (cmd.startswith("<show>") or cmd.startswith("<test><security-policy-match>")):
        die("only <show>...</show> and <test><security-policy-match> commands are allowed (read-only)")
    r = api.call({"type": "op", "cmd": cmd}, method="POST")
    print(json.dumps(xml_to_obj(r.find("./result")), indent=2))


def cmd_registered(api, a):
    inner = f"<ip>{escape(a.ip)}</ip>" if a.ip else "<all/>"
    if a.tag:
        inner = f"<tag><entry name={quoteattr(a.tag)}/></tag>"
    r = api.call({"type": "op", "cmd": f"<show><object><registered-ip>{inner}</registered-ip></object></show>"},
                 method="POST")
    print(json.dumps(xml_to_obj(r.find("./result")), indent=2))


def cmd_tag_ip(a):
    verb = "unregister" if a.unregister else "register"
    timeout = "" if a.unregister else f" timeout={quoteattr(str(a.timeout))}"
    msg = (f"<uid-message><version>1.0</version><type>update</type><payload><{verb}>"
           f"<entry ip={quoteattr(a.ip)}><tag><member{timeout}>{escape(a.tag)}</member></tag></entry>"
           f"</{verb}></payload></uid-message>")
    plan = {"action": f"fw.block_indicator ({verb} DAG tag)", "tier": "C", "host": os.environ.get("PANOS_HOST"),
            "ip": a.ip, "tag": a.tag, "timeout_s": None if a.unregister else a.timeout, "cmd": msg}
    if not a.execute or a.confirm != a.ip:
        plan["executed"] = False
        plan["note"] = "Dry run. Re-run with --execute --confirm <ip> after human approval."
        print(json.dumps(plan, indent=2))
        return
    api = PanOS(key_env="PANOS_RESPONSE_API_KEY")
    params = {"type": "user-id", "cmd": msg}
    if a.vsys:
        params["vsys"] = a.vsys
    r = api.call(params, method="POST")
    plan["executed"] = True
    plan["response"] = xml_to_obj(r)
    print(json.dumps(plan, indent=2))


def main():
    p = argparse.ArgumentParser(description="PAN-OS XML API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("logs", help="query logs (async job, paged with skip)")
    s.add_argument("--type", default="traffic")
    s.add_argument("--query", default="", help="PAN-OS log filter, e.g. \"( addr.src in 10.1.2.3 )\"")
    s.add_argument("--max", type=int, default=500, help="total entries to return")
    s.add_argument("--page-size", type=int, default=1000, help="nlogs per job (max 5000)")
    s.add_argument("--dir", choices=["backward", "forward"], default="backward")
    s.add_argument("--wait", type=int, default=120, help="seconds to wait per job")

    s = sub.add_parser("rules", help="security rulebase (running config by default)")
    s.add_argument("--vsys", default="vsys1")
    s.add_argument("--device-group", help="Panorama device group (pre/post rules)")
    s.add_argument("--action", choices=["show", "get"], default="show", help="show=running, get=candidate")

    s = sub.add_parser("config", help="read config at an xpath")
    s.add_argument("--xpath", required=True)
    s.add_argument("--action", choices=["show", "get"], default="show")

    s = sub.add_parser("op", help="read-only operational command (<show> or <test><security-policy-match>)")
    s.add_argument("cmd")

    s = sub.add_parser("registered-ips", help="list IP-to-tag registrations (DAG membership)")
    s.add_argument("--ip")
    s.add_argument("--tag")

    s = sub.add_parser("tag-ip", help="TIER C: register/unregister an IP tag for a Dynamic Address Group")
    s.add_argument("--ip", required=True)
    s.add_argument("--tag", required=True)
    s.add_argument("--timeout", type=int, default=86400, help="seconds, 0-2592000 (0 = never expires)")
    s.add_argument("--unregister", action="store_true", help="rollback: remove the tag")
    s.add_argument("--vsys")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default="", help="must equal --ip to execute")

    a = p.parse_args()
    if a.cmd == "tag-ip":
        if not 0 <= a.timeout <= 2592000:
            die("timeout must be 0-2592000")
        cmd_tag_ip(a)
        return
    api = PanOS()
    {"logs": cmd_logs, "rules": cmd_rules, "config": cmd_config, "op": cmd_op,
     "registered-ips": cmd_registered}[a.cmd](api, a)


if __name__ == "__main__":
    main()
