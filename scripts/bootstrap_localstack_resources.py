"""Create the dedicated SOAR test resources in the project's LocalStack lab."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.aws_clients import get_ec2_client, get_iam_client, get_s3_client, get_sts_client  # noqa: E402

IAM_USER = "soar-test-compromised-user"
VPC_NAME = "SOAR-Test-VPC"
SG_NAME = "SOAR-Test-Exposed-SG"
BUCKET = "cloud-control-plane-soar-audit-000000000000"


def _assert_localstack(endpoint):
    parsed = urlparse(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1"} or parsed.port != 4567:
        raise RuntimeError("Refusing to provision resources outside LocalStack loopback port 4567.")
    with urllib.request.urlopen(endpoint.rstrip("/") + "/_localstack/health", timeout=5) as response:
        health = json.loads(response.read().decode("utf-8"))
    required = {"iam", "ec2", "s3", "sts"}
    ready_states = {"available", "running"}
    unavailable = {
        name: health.get("services", {}).get(name)
        for name in required
        if health.get("services", {}).get(name) not in ready_states
    }
    if unavailable:
        raise RuntimeError(f"Required LocalStack services are unavailable: {unavailable}")
    identity = get_sts_client().get_caller_identity()
    if identity.get("Account") != "000000000000":
        raise RuntimeError("Refusing to provision outside LocalStack account 000000000000.")
    return health


def provision():
    endpoint = os.getenv("LOCALSTACK_ENDPOINT", "http://localhost:4567")
    health = _assert_localstack(endpoint)
    iam, ec2, s3 = get_iam_client(), get_ec2_client(), get_s3_client()

    try:
        iam.get_user(UserName=IAM_USER)
        user_created = False
    except iam.exceptions.NoSuchEntityException:
        iam.create_user(UserName=IAM_USER)
        user_created = True

    vpcs = ec2.describe_vpcs(
        Filters=[{"Name": "tag:Name", "Values": [VPC_NAME]}]
    )["Vpcs"]
    if vpcs:
        vpc_id = vpcs[0]["VpcId"]
        vpc_created = False
    else:
        vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]
        vpc_id = vpc["VpcId"]
        ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": VPC_NAME}])
        vpc_created = True

    groups = ec2.describe_security_groups()["SecurityGroups"]
    group = next((g for g in groups if g.get("GroupName") == SG_NAME and g.get("VpcId") == vpc_id), None)
    if group:
        group_id = group["GroupId"]
        group_created = False
    else:
        created = ec2.create_security_group(
            GroupName=SG_NAME,
            Description="Dedicated SOAR LocalStack remediation test group",
            VpcId=vpc_id,
        )
        group_id = created["GroupId"]
        group_created = True

    try:
        s3.head_bucket(Bucket=BUCKET)
        bucket_created = False
    except s3.exceptions.ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code not in {"404", "NoSuchBucket", "NotFound"}:
            raise
        s3.create_bucket(Bucket=BUCKET)
        bucket_created = True

    resources = {
        "iam_user": IAM_USER,
        "security_group_id": group_id,
        "security_group_name": SG_NAME,
        "vpc_id": vpc_id,
        "audit_bucket": BUCKET,
    }
    config_path = ROOT / "config" / "test_resources.json"
    config_path.write_text(json.dumps(resources, indent=2) + "\n", encoding="utf-8")
    events_path = ROOT / "events" / "sample_events.json"
    if events_path.exists():
        events = json.loads(events_path.read_text(encoding="utf-8"))
        for event in events:
            if event.get("event_type") == "SECURITY_GROUP_CHANGE":
                event["resource_id"] = group_id
        events_path.write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "READY",
        "endpoint": endpoint,
        "localstack_version": health.get("version"),
        "account": "000000000000",
        "created": {"iam_user": user_created, "vpc": vpc_created, "security_group": group_created, "audit_bucket": bucket_created},
        "resources": resources,
        "config_file": str(config_path),
        "sample_events_file": str(events_path),
    }


def main():
    parser = argparse.ArgumentParser(description="Provision only the named SOAR test resources in the project LocalStack lab.")
    parser.add_argument("--execute", action="store_true", help="Required opt-in to create the isolated lab resources.")
    args = parser.parse_args()
    if not args.execute:
        parser.error("pass --execute to create the guarded LocalStack lab resources")
    try:
        print(json.dumps(provision(), indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "FAILED", "error": f"{type(exc).__name__}: {exc}"}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
