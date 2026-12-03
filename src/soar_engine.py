import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from botocore.exceptions import ClientError
from src.retry import retry_call, RetryExhaustedError

from src.aws_clients import (
    get_iam_client,
    get_ec2_client,
    get_s3_client,
)

ROOT = Path(__file__).resolve().parent.parent
RESOURCES_FILE = ROOT / "config/test_resources.json"
ALLOWLIST_FILE = ROOT / "config/allowlist.json"

POLICY_NAME = "SOAR-CompromisedUser-DenyAll"


def call_with_retry(operation, operation_name, retry_log):
    try:
        result, metadata = retry_call(
            operation,
            operation_name=operation_name,
        )
    except RetryExhaustedError as exc:
        retry_log.append(exc.retry_metadata)
        raise

    retry_log.append(metadata)

    return result


def load_config():
    resources = json.loads(RESOURCES_FILE.read_text())
    allowlist = json.loads(ALLOWLIST_FILE.read_text())
    return resources, set(allowlist["protected_principals"])


def snapshot(iam, username, retry_log=None):
    if retry_log is None:
        retry_log = []

    user = call_with_retry(
        lambda: iam.get_user(UserName=username),
        "iam.get_user",
        retry_log,
    )

    policies = call_with_retry(
        lambda: iam.list_attached_user_policies(
            UserName=username
        ),
        "iam.list_attached_user_policies",
        retry_log,
    )

    keys = call_with_retry(
        lambda: iam.list_access_keys(
            UserName=username
        ),
        "iam.list_access_keys",
        retry_log,
    )

    return {
        "user": user["User"],
        "attached_policies": policies["AttachedPolicies"],
        "access_keys": keys["AccessKeyMetadata"],
    }


def save_audit(s3, bucket, record, retry_log=None):
    if retry_log is None:
        retry_log = []

    key = (
        f"incidents/{record['timestamp'][:10]}/"
        f"{record['correlation_id']}.json"
    )

    def upload():
        return s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(record, indent=2, default=str),
            ContentType="application/json",
        )

    try:
        result, metadata = retry_call(
            upload,
            operation_name="s3.put_object",
        )
    except RetryExhaustedError as exc:
        retry_log.append(exc.retry_metadata)
        raise

    retry_log.append(metadata)

    return key


def contain_iam_user(username, execute=False):
    resources, protected = load_config()

    if username != resources["iam_user"]:
        raise ValueError("Target is not the configured test IAM user.")

    iam = get_iam_client()
    s3 = get_s3_client()

    retry_log = []

    principal_response = call_with_retry(
        lambda: iam.get_user(UserName=username),
        "iam.get_user",
        retry_log,
    )

    principal_arn = principal_response["User"]["Arn"]

    correlation_id = "iam-" + uuid.uuid4().hex

    if principal_arn in protected:
        return {
            "correlation_id": correlation_id,
            "status": "BLOCKED_PROTECTED_PRINCIPAL",
            "principal": principal_arn,
        }

    before = snapshot(
        iam,
        username,
        retry_log=retry_log,
    )

    record = {
        "correlation_id": correlation_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "principal": principal_arn,
        "target": username,
        "mode": "EXECUTE" if execute else "DRY_RUN",
        "before": before,
        "after": None,
        "actions": [],
        "retry_log": retry_log,
        "status": "DRY_RUN",
    }

    if not execute:
        record["actions"] = [
            "WOULD_ATTACH_DENY_ALL",
            "WOULD_DEACTIVATE_ACTIVE_KEYS",
            "WOULD_VERIFY_CONTAINMENT",
        ]
        return record

    try:
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
            }],
        }

        policy_arn = (
            "arn:aws:iam::000000000000:policy/"
            + POLICY_NAME
        )

        try:
            call_with_retry(
                lambda: iam.get_policy(PolicyArn=policy_arn),
                "iam.get_policy",
                retry_log,
            )
        except iam.exceptions.NoSuchEntityException:
            try:
                response = call_with_retry(
                    lambda: iam.create_policy(
                        PolicyName=POLICY_NAME,
                        PolicyDocument=json.dumps(policy_document),
                    ),
                    "iam.create_policy",
                    retry_log,
                )
                policy_arn = response["Policy"]["Arn"]
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
                    raise
                call_with_retry(
                    lambda: iam.get_policy(PolicyArn=policy_arn),
                    "iam.get_policy",
                    retry_log,
                )

        attached = any(
            item["PolicyArn"] == policy_arn
            for item in before["attached_policies"]
        )

        if not attached:
            call_with_retry(
                lambda: iam.attach_user_policy(
                    UserName=username,
                    PolicyArn=policy_arn,
                ),
                "iam.attach_user_policy",
                retry_log,
            )
            record["actions"].append("DENY_ALL_POLICY_ATTACHED")
        else:
            record["actions"].append(
                "DENY_ALL_POLICY_ALREADY_ATTACHED"
            )

        for key in before["access_keys"]:
            if key["Status"] == "Active":
                call_with_retry(
                    lambda: iam.update_access_key(
                        UserName=username,
                        AccessKeyId=key["AccessKeyId"],
                        Status="Inactive",
                    ),
                    "iam.update_access_key",
                    retry_log,
                )
                record["actions"].append(
                    "ACCESS_KEY_DEACTIVATED"
                )

        # Independent read-back verification.
        after = snapshot(iam, username, retry_log=retry_log)
        record["after"] = after

        policy_verified = any(
            item["PolicyArn"] == policy_arn
            for item in after["attached_policies"]
        )

        active_keys = [
            key["AccessKeyId"]
            for key in after["access_keys"]
            if key["Status"] == "Active"
        ]

        record["verification"] = {
            "deny_all_attached": policy_verified,
            "active_access_keys": active_keys,
            "all_keys_inactive": len(active_keys) == 0,
        }

        if policy_verified and not active_keys:
            record["status"] = "VERIFIED"
        else:
            record["status"] = "VERIFICATION_FAILED"

    except Exception as exc:
        record["status"] = "ERROR"
        record["error"] = str(exc)

        try:
            record["after"] = snapshot(iam, username, retry_log=retry_log)
        except Exception as snapshot_error:
            record["snapshot_error"] = str(snapshot_error)

    # Persist both successful and failed execution records.
    try:
        record["audit_object"] = save_audit(
            s3,
            resources["audit_bucket"],
            record,
            retry_log=retry_log,
        )
    except Exception as audit_error:
        record["audit_error"] = str(audit_error)
        record["status"] = (
            "AUDIT_FAILED"
            if record["status"] == "VERIFIED"
            else record["status"]
        )

    return record


def get_public_ssh_revoke_permissions(permissions):
    """
    Identify only public IPv4/IPv6 SSH access.
    Preserve private CIDRs and unrelated security-group rules.
    """
    revoke_permissions = []

    for permission in permissions:
        protocol = permission.get("IpProtocol")

        if protocol not in ("tcp", "6"):
            continue

        if protocol != "-1":
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            # Revoke only exact SSH permissions. AWS revocation of a
            # range containing port 22 removes the whole range.
            if from_port != 22 or to_port != 22:
                continue

        public_ipv4 = [
            item for item in permission.get("IpRanges", [])
            if item.get("CidrIp") == "0.0.0.0/0"
        ]

        public_ipv6 = [
            item for item in permission.get("Ipv6Ranges", [])
            if item.get("CidrIpv6") == "::/0"
        ]

        if not public_ipv4 and not public_ipv6:
            continue

        revoke = {"IpProtocol": protocol}

        if protocol != "-1":
            revoke["FromPort"] = permission["FromPort"]
            revoke["ToPort"] = permission["ToPort"]

        if public_ipv4:
            revoke["IpRanges"] = public_ipv4

        if public_ipv6:
            revoke["Ipv6Ranges"] = public_ipv6

        revoke_permissions.append(revoke)

    return revoke_permissions


def has_public_ssh_access(permissions):
    """Detect public SSH, including broad rules that cannot be split safely."""
    for permission in permissions:
        protocol = permission.get("IpProtocol")
        if protocol not in ("tcp", "6", "-1"):
            continue
        if protocol != "-1":
            start, end = permission.get("FromPort"), permission.get("ToPort")
            if start is None or end is None or not start <= 22 <= end:
                continue
        if any(r.get("CidrIp") == "0.0.0.0/0" for r in permission.get("IpRanges", [])):
            return True
        if any(r.get("CidrIpv6") == "::/0" for r in permission.get("Ipv6Ranges", [])):
            return True
    return False


def has_unresolved_public_ssh(permissions):
    for permission in permissions:
        protocol = permission.get("IpProtocol")
        if protocol not in ("tcp", "6", "-1"):
            continue
        if protocol != "-1":
            start, end = permission.get("FromPort"), permission.get("ToPort")
            if start is None or end is None or not start <= 22 <= end:
                continue
        public = any(r.get("CidrIp") == "0.0.0.0/0" for r in permission.get("IpRanges", []))
        public = public or any(r.get("CidrIpv6") == "::/0" for r in permission.get("Ipv6Ranges", []))
        if public and not (
            protocol in ("tcp", "6")
            and permission.get("FromPort") == 22
            and permission.get("ToPort") == 22
        ):
            return True
    return False


def contain_security_group(execute=False):
    resources, _ = load_config()

    ec2 = get_ec2_client()
    s3 = get_s3_client()

    retry_log = []
    group_id = resources["security_group_id"]

    before_response = call_with_retry(
        lambda: ec2.describe_security_groups(
            GroupIds=[group_id]
        ),
        "ec2.describe_security_groups",
        retry_log,
    )
    before = before_response["SecurityGroups"][0]

    revoke_permissions = get_public_ssh_revoke_permissions(
        before["IpPermissions"]
    )

    ssh_exposed = has_public_ssh_access(before["IpPermissions"])
    unresolved_public_ssh = has_unresolved_public_ssh(before["IpPermissions"])

    record = {
        "correlation_id": "network-" + uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "NETWORK_CONTAINMENT",
        "target": group_id,
        "mode": "EXECUTE" if execute else "DRY_RUN",
        "before": {
            "group_name": before["GroupName"],
            "ingress_rules": before["IpPermissions"],
            "ssh_exposed": ssh_exposed,
            "unresolved_public_ssh": unresolved_public_ssh,
        },
        "actions": [],
        "after": None,
        "retry_log": retry_log,
        "status": "DRY_RUN",
    }

    if not execute:
        record["actions"] = (
            ["BROAD_PUBLIC_SSH_REQUIRES_MANUAL_REVIEW"]
            if unresolved_public_ssh
            else (["WOULD_REMOVE_PUBLIC_SSH_RULE"]
                  if revoke_permissions
                  else ["NO_PUBLIC_SSH_RULE_FOUND"])
        )
        return record

    try:
        if revoke_permissions:
            for permission in revoke_permissions:
                call_with_retry(
                    lambda permission=permission:
                        ec2.revoke_security_group_ingress(
                            GroupId=group_id,
                            IpPermissions=[permission],
                        ),
                    "ec2.revoke_security_group_ingress",
                    retry_log,
                )

            record["actions"].append(
                "PUBLIC_SSH_RULES_REMOVED"
            )
        elif unresolved_public_ssh:
            record["actions"].append(
                "BROAD_PUBLIC_SSH_REQUIRES_MANUAL_REVIEW"
            )
        else:
            record["actions"].append(
                "PUBLIC_SSH_RULES_ALREADY_ABSENT"
            )

        # Independently verify the security-group configuration.
        after_response = call_with_retry(
            lambda: ec2.describe_security_groups(
                GroupIds=[group_id]
            ),
            "ec2.describe_security_groups",
            retry_log,
        )
        after = after_response["SecurityGroups"][0]

        remaining_public_ssh = get_public_ssh_revoke_permissions(after["IpPermissions"])
        ssh_still_exposed = has_public_ssh_access(after["IpPermissions"])
        unresolved_after = has_unresolved_public_ssh(after["IpPermissions"])

        record["after"] = {
            "ingress_rules": after["IpPermissions"],
            "ssh_exposed": ssh_still_exposed,
            "unresolved_public_ssh": unresolved_after,
        }

        record["verification"] = {
            "public_ssh_removed": not ssh_still_exposed,
            "remaining_public_ssh_rules": remaining_public_ssh,
            "manual_review_required": unresolved_after,
        }

        record["status"] = (
            "VERIFIED"
            if not ssh_still_exposed
            else "VERIFICATION_FAILED"
        )

    except Exception as exc:
        record["status"] = "ERROR"
        record["error"] = str(exc)

    # Persist successful and failed execution records.
    try:
        record["audit_object"] = save_audit(
            s3,
            resources["audit_bucket"],
            record,
            retry_log=retry_log,
        )
    except Exception as audit_error:
        record["audit_error"] = str(audit_error)

        if record["status"] == "VERIFIED":
            record["status"] = "AUDIT_FAILED"

    return record


def main():
    parser = argparse.ArgumentParser(
        description="Local cloud-control-plane SOAR engine"
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute IAM and network containment. Default is dry-run.",
    )

    args = parser.parse_args()

    resources, _ = load_config()

    iam_result = contain_iam_user(
        resources["iam_user"],
        execute=args.execute,
    )

    network_result = contain_security_group(
        execute=args.execute,
    )

    results = {
        "mode": "EXECUTE" if args.execute else "DRY_RUN",
        "iam_containment": iam_result,
        "network_containment": network_result,
    }

    print(json.dumps(results, indent=2, default=str))

    if args.execute:
        successful = (
            iam_result["status"] == "VERIFIED"
            and network_result["status"] == "VERIFIED"
        )

        if not successful:
            sys.exit(1)


if __name__ == "__main__":
    main()
