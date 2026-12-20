#!/usr/bin/env python3
"""AWS security services read-only CLI for blue-team agents (Python 3 standard library only, SigV4 signed).

Tested status: NOT tested against a live AWS account. Request shapes follow the official API references:
  Security Hub GetFindings / GetFindingsV2: https://docs.aws.amazon.com/securityhub/1.0/APIReference/
  GuardDuty ListDetectors / ListFindings / GetFindings: https://docs.aws.amazon.com/guardduty/latest/APIReference/
  CloudTrail LookupEvents: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
  IAM Access Analyzer ListFindingsV2: https://docs.aws.amazon.com/access-analyzer/latest/APIReference/
  IAM UpdateAccessKey (response, gated): https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html
Prefer the AWS CLI or the AWS MCP servers when available; this exists for hosts that only have Python.

Required IAM permissions (read): securityhub:GetFindings, guardduty:ListDetectors, guardduty:ListFindings,
guardduty:GetFindings, cloudtrail:LookupEvents, access-analyzer:ListFindings (or AWS managed SecurityAudit
+ AWSSecurityHubReadOnlyAccess + AmazonGuardDutyReadOnlyAccess).
Response (separate credentials, tier C): iam:UpdateAccessKey.

Credentials from the environment only: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, optional AWS_SESSION_TOKEN,
AWS_REGION (or AWS_DEFAULT_REGION). For SSO / profiles: eval "$(aws configure export-credentials --format env)".

Examples:
  aws_security_api.py securityhub --since 24h --severity CRITICAL HIGH --limit 200
  aws_security_api.py securityhub-v2 --since 24h --limit 100
  aws_security_api.py guardduty --since 7d --min-severity 7 --limit 100
  aws_security_api.py cloudtrail --since 24h --attr Username=alice --limit 200
  aws_security_api.py access-analyzer --analyzer-arn arn:aws:access-analyzer:us-east-1:111122223333:analyzer/org
  aws_security_api.py disable-key --user alice --access-key-id AKIA...           # dry-run only
  aws_security_api.py disable-key --user alice --access-key-id AKIA... --execute --confirm AKIA...
"""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 60


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def since_dt(value):
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, u = int(m.group(1)), m.group(2)
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[u]
    return dt.datetime.now(dt.timezone.utc) - delta


def creds():
    ak, sk = os.environ.get("AWS_ACCESS_KEY_ID"), os.environ.get("AWS_SECRET_ACCESS_KEY")
    if not ak or not sk:
        die("set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (or export them from a profile with "
            "'aws configure export-credentials --format env')")
    return ak, sk, os.environ.get("AWS_SESSION_TOKEN")


def region_of(args):
    r = getattr(args, "region", None) or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not r:
        die("set --region or AWS_REGION")
    return r


def _sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signed_request(service, region, host, method, path, body=b"", headers=None, query=""):
    """SigV4 sign and send; retries on throttling. Returns parsed JSON (or raw text for XML)."""
    ak, sk, token = creds()
    headers = dict(headers or {})
    for attempt in range(7):
        now = dt.datetime.now(dt.timezone.utc)
        amz_date, datestamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        h = {k.lower(): v for k, v in headers.items()}
        h["host"] = host
        h["x-amz-date"] = amz_date
        if token:
            h["x-amz-security-token"] = token
        payload_hash = hashlib.sha256(body).hexdigest()
        h["x-amz-content-sha256"] = payload_hash
        signed = ";".join(sorted(h))
        canon_headers = "".join(f"{k}:{h[k].strip()}\n" for k in sorted(h))
        canon_path = urllib.parse.quote(path, safe="/-_.~")
        canon_req = "\n".join([method, canon_path, query, canon_headers, signed, payload_hash])
        scope = f"{datestamp}/{region}/{service}/aws4_request"
        sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon_req.encode()).hexdigest()])
        k = _sign(_sign(_sign(_sign(("AWS4" + sk).encode(), datestamp), region), service), "aws4_request")
        sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        h["authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
        url = f"https://{host}{canon_path}" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, data=body if method != "GET" else None, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                text = resp.read().decode("utf-8")
                try:
                    return json.loads(text) if text else {}
                except json.JSONDecodeError:
                    return {"raw": text}
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            throttled = e.code in (429, 500, 502, 503, 504) or (e.code == 400 and "Throttl" in text)
            if throttled and attempt < 6:
                ra = e.headers.get("Retry-After")
                time.sleep(float(ra) if ra and ra.isdigit() else min(2 ** attempt, 30))
                continue
            die(f"HTTP {e.code} {service}: {text[:600]}")
        except urllib.error.URLError as e:
            if attempt < 6:
                time.sleep(min(2 ** attempt, 30))
                continue
            die(f"network error: {e.reason}")
    die("retries exhausted")


def rest_json(service, region, host, path, payload, method="POST"):
    body = json.dumps(payload).encode() if method != "GET" else b""
    return signed_request(service, region, host, method, path, body, {"content-type": "application/json"})


# ---------------- Security Hub ----------------
def cmd_securityhub(args):
    region = region_of(args)
    host = f"securityhub.{region}.amazonaws.com"
    filters = {"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
               "WorkflowStatus": [{"Value": s, "Comparison": "EQUALS"} for s in args.workflow]}
    if args.since:
        filters["UpdatedAt"] = [{"Start": since_dt(args.since).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 "End": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}]
    if args.severity:
        filters["SeverityLabel"] = [{"Value": s, "Comparison": "EQUALS"} for s in args.severity]
    if args.resource_id:
        filters["ResourceId"] = [{"Value": args.resource_id, "Comparison": "EQUALS"}]
    out, token = [], None
    while len(out) < args.limit:
        payload = {"Filters": filters, "MaxResults": min(100, args.limit - len(out))}
        if token:
            payload["NextToken"] = token
        resp = rest_json("securityhub", region, host, "/findings", payload)
        out.extend(resp.get("Findings", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out[:args.limit]


def cmd_securityhub_v2(args):
    region = region_of(args)
    host = f"securityhub.{region}.amazonaws.com"
    comp = {"Operator": "AND", "StringFilters": [], "DateFilters": []}
    if args.since:
        comp["DateFilters"].append({"FieldName": "finding_info.modified_time", "Filter": {
            "Start": since_dt(args.since).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "End": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}})
    for sev in args.severity or []:
        comp["StringFilters"].append({"FieldName": "severity", "Filter": {"Value": sev.title(), "Comparison": "EQUALS"}})
    comp = {k: v for k, v in comp.items() if v}
    payload_base = {"Filters": {"CompositeFilters": [comp], "CompositeOperator": "AND"}} if len(comp) > 1 else {}
    out, token = [], None
    while len(out) < args.limit:
        payload = dict(payload_base, MaxResults=min(100, args.limit - len(out)))
        if token:
            payload["NextToken"] = token
        resp = rest_json("securityhub", region, host, "/findingsv2", payload)
        out.extend(resp.get("Findings", []))
        token = resp.get("NextToken")
        if not token:
            break
    return out[:args.limit]


# ---------------- GuardDuty ----------------
def cmd_guardduty(args):
    region = region_of(args)
    host = f"guardduty.{region}.amazonaws.com"
    detector = args.detector_id
    if not detector:
        resp = signed_request("guardduty", region, host, "GET", "/detector")
        ids = resp.get("detectorIds") or []
        if not ids:
            die(f"no GuardDuty detector in {region}")
        detector = ids[0]
    criterion = {"service.archived": {"eq": ["true" if args.archived else "false"]}}
    if args.since:
        criterion["updatedAt"] = {"gte": int(since_dt(args.since).timestamp() * 1000)}
    if args.min_severity is not None:
        criterion["severity"] = {"gte": args.min_severity}
    if args.type:
        criterion["type"] = {"eq": args.type}
    ids, token = [], None
    while len(ids) < args.limit:
        payload = {"findingCriteria": {"criterion": criterion}, "maxResults": min(50, args.limit - len(ids)),
                   "sortCriteria": {"attributeName": "updatedAt", "orderBy": "DESC"}}
        if token:
            payload["nextToken"] = token
        resp = rest_json("guardduty", region, host, f"/detector/{detector}/findings", payload)
        ids.extend(resp.get("findingIds", []))
        token = resp.get("nextToken")
        if not token:
            break
    findings = []
    for i in range(0, len(ids[:args.limit]), 50):
        resp = rest_json("guardduty", region, host, f"/detector/{detector}/findings/get",
                         {"findingIds": ids[i:i + 50]})
        findings.extend(resp.get("findings", []))
    return {"detectorId": detector, "findings": findings}


# ---------------- CloudTrail ----------------
CT_ATTRS = {"EventId", "EventName", "ReadOnly", "Username", "ResourceType", "ResourceName", "EventSource", "AccessKeyId"}


def cmd_cloudtrail(args):
    region = region_of(args)
    host = f"cloudtrail.{region}.amazonaws.com"
    payload = {"StartTime": int(since_dt(args.since).timestamp()), "EndTime": int(time.time())}
    if args.attr:
        key, _, val = args.attr.partition("=")
        if key not in CT_ATTRS or not val:
            die(f"--attr must be Key=Value with Key in {sorted(CT_ATTRS)} (LookupEvents accepts one attribute)")
        payload["LookupAttributes"] = [{"AttributeKey": key, "AttributeValue": val}]
    out, token = [], None
    while len(out) < args.limit:
        p = dict(payload, MaxResults=min(50, args.limit - len(out)))
        if token:
            p["NextToken"] = token
        body = json.dumps(p).encode()
        resp = signed_request("cloudtrail", region, host, "POST", "/", body, {
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"})
        for ev in resp.get("Events", []):
            if isinstance(ev.get("CloudTrailEvent"), str):
                try:
                    ev["CloudTrailEvent"] = json.loads(ev["CloudTrailEvent"])
                except json.JSONDecodeError:
                    pass
            out.append(ev)
        token = resp.get("NextToken")
        if not token:
            break
        time.sleep(0.5)  # LookupEvents is limited to about 2 requests per second per account per region
    return out[:args.limit]


# ---------------- IAM Access Analyzer ----------------
def cmd_access_analyzer(args):
    region = region_of(args)
    host = f"access-analyzer.{region}.amazonaws.com"
    flt = {"status": {"eq": [args.status]}}
    out, token = [], None
    while len(out) < args.limit:
        payload = {"analyzerArn": args.analyzer_arn, "filter": flt, "maxResults": min(100, args.limit - len(out))}
        if token:
            payload["nextToken"] = token
        resp = rest_json("access-analyzer", region, host, "/findingv2", payload)
        out.extend(resp.get("findings", []))
        token = resp.get("nextToken")
        if not token:
            break
    return out[:args.limit]


# ---------------- Response (tier C, gated) ----------------
def cmd_disable_key(args):
    plan = {"action": "cloud.disable_key", "tier": "C", "api": "iam:UpdateAccessKey",
            "user": args.user, "access_key_id": args.access_key_id, "new_status": "Inactive",
            "rollback": f"aws iam update-access-key --user-name {args.user} --access-key-id {args.access_key_id} --status Active"}
    if not args.execute or args.confirm != args.access_key_id:
        plan["executed"] = False
        plan["note"] = "dry-run: add --execute --confirm <access-key-id> after human approval"
        return plan
    query = urllib.parse.urlencode({"Action": "UpdateAccessKey", "Version": "2010-05-08",
                                    "UserName": args.user, "AccessKeyId": args.access_key_id,
                                    "Status": "Inactive"}).encode()
    resp = signed_request("iam", "us-east-1", "iam.amazonaws.com", "POST", "/", query,
                          {"content-type": "application/x-www-form-urlencoded; charset=utf-8"})
    plan["executed"] = True
    plan["response"] = resp
    return plan


def main():
    p = argparse.ArgumentParser(description="AWS security services read-only CLI (SigV4, stdlib only)")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--region", help="defaults to AWS_REGION / AWS_DEFAULT_REGION")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("securityhub", parents=[common], help="Security Hub GetFindings (ASFF)")
    s.add_argument("--since")
    s.add_argument("--severity", nargs="*", help="CRITICAL HIGH MEDIUM LOW INFORMATIONAL")
    s.add_argument("--workflow", nargs="*", default=["NEW", "NOTIFIED"])
    s.add_argument("--resource-id")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("securityhub-v2", parents=[common], help="Security Hub GetFindingsV2 (OCSF)")
    s.add_argument("--since")
    s.add_argument("--severity", nargs="*", help="Critical High Medium Low Informational")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("guardduty", parents=[common], help="GuardDuty ListFindings + GetFindings")
    s.add_argument("--detector-id")
    s.add_argument("--since")
    s.add_argument("--min-severity", type=float)
    s.add_argument("--type", nargs="*")
    s.add_argument("--archived", action="store_true")
    s.add_argument("--limit", type=int, default=50)

    s = sub.add_parser("cloudtrail", parents=[common], help="CloudTrail LookupEvents (90 days of management events)")
    s.add_argument("--since", default="24h")
    s.add_argument("--attr", help="one of Username=, EventName=, AccessKeyId=, ResourceName=, EventSource=, ...")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("access-analyzer", parents=[common], help="IAM Access Analyzer ListFindingsV2")
    s.add_argument("--analyzer-arn", required=True)
    s.add_argument("--status", default="ACTIVE")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("disable-key", parents=[common], help="TIER C: deactivate an IAM access key (dry-run unless confirmed)")
    s.add_argument("--user", required=True)
    s.add_argument("--access-key-id", required=True)
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the access key ID")

    args = p.parse_args()
    handler = {"securityhub": cmd_securityhub, "securityhub-v2": cmd_securityhub_v2, "guardduty": cmd_guardduty,
               "cloudtrail": cmd_cloudtrail, "access-analyzer": cmd_access_analyzer,
               "disable-key": cmd_disable_key}[args.cmd]
    result = handler(args)
    count = len(result) if isinstance(result, list) else None
    json.dump({"command": args.cmd, "count": count, "results": result}, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
