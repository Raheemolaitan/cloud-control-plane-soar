"""Run reviewer follow-up scenarios against the isolated project LocalStack.

This script refuses non-loopback endpoints, non-LocalStack account IDs, and
unexpected configured resources before making any changes. It writes sanitized
JSON evidence under evidence/localstack-validation/<run-id>/.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import drift_healer, soar_engine, storage_playbook  # noqa: E402
from src.aws_clients import (  # noqa: E402
    get_ec2_client,
    get_iam_client,
    get_s3_client,
    get_sts_client,
)
from src.orchestrator import process_incidents  # noqa: E402


def _json_safe(value):
    """Redact access key identifiers and secrets from saved evidence."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key.lower() == "access_keys" and isinstance(item, dict):
                result[key] = {
                    f"ACCESS_KEY_{index}": _json_safe(status)
                    for index, (_, status) in enumerate(sorted(item.items()), start=1)
                }
            elif key.lower() in {"accesskeyid", "secretaccesskey", "secretkey"}:
                result[key] = "<redacted>"
            else:
                result[key] = _json_safe(item)
        return result
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [_json_safe(item) for item in value]
    return value


def _save(path: Path, value):
    path.write_text(
        json.dumps(_json_safe(value), indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )


def _health(endpoint):
    url = endpoint.rstrip("/") + "/_localstack/health"
    with urllib.request.urlopen(url, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def _exact_public_rule_present(permissions, port, cidr):
    return any(
        p.get("IpProtocol") in ("tcp", "6")
        and p.get("FromPort") == port
        and p.get("ToPort") == port
        and any(r.get("CidrIp") == cidr for r in p.get("IpRanges", []))
        for p in permissions
    )


def _authorize_if_missing(ec2, group_id, permissions, port, cidr, *, ipv6=False):
    if _exact_public_rule_present(permissions, port, cidr):
        return False
    rule = {
        "IpProtocol": "tcp",
        "FromPort": port,
        "ToPort": port,
        "Ipv6Ranges" if ipv6 else "IpRanges": [
            {"CidrIpv6" if ipv6 else "CidrIp": cidr}
        ],
    }
    ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[rule]
    )
    return True


def _incident_audit_keys(s3, bucket, prefix):
    paginator = s3.get_paginator("list_objects_v2")
    keys = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(item["Key"] for item in page.get("Contents", []))
    return sorted(keys)


def _preflight(endpoint):
    parsed = urlparse(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise RuntimeError("Set LOCALSTACK_ENDPOINT to a loopback HTTP URL.")
    if parsed.port != 4567:
        raise RuntimeError(
            "This project is configured for the guardduty-remediation LocalStack on port 4567."
        )

    health = _health(endpoint)
    required = {"iam", "ec2", "s3", "sts"}
    ready_states = {"available", "running"}
    unavailable = {
        service: health.get("services", {}).get(service)
        for service in required
        if health.get("services", {}).get(service) not in ready_states
    }
    if unavailable:
        raise RuntimeError(f"Required LocalStack services are unavailable: {unavailable}")

    identity = get_sts_client().get_caller_identity()
    if identity.get("Account") != "000000000000":
        raise RuntimeError(
            "Refusing to mutate resources outside LocalStack account 000000000000."
        )

    resources, protected = soar_engine.load_config()
    expected = {
        "iam_user": "soar-test-compromised-user",
        "security_group_name": "SOAR-Test-Exposed-SG",
        "audit_bucket": "cloud-control-plane-soar-audit-000000000000",
    }
    for key, value in expected.items():
        if resources.get(key) != value:
            raise RuntimeError(
                f"Configured {key} does not match the dedicated lab target; refusing to continue."
            )

    iam = get_iam_client()
    ec2 = get_ec2_client()
    s3 = get_s3_client()
    user = iam.get_user(UserName=resources["iam_user"])["User"]
    if user["Arn"] in protected:
        raise RuntimeError("The configured lab user is protected; refusing to continue.")
    group = ec2.describe_security_groups(
        GroupIds=[resources["security_group_id"]]
    )["SecurityGroups"][0]
    if group.get("GroupName") != expected["security_group_name"]:
        raise RuntimeError("Security-group ID/name mismatch; refusing to continue.")
    s3.head_bucket(Bucket=resources["audit_bucket"])

    broad = soar_engine.get_public_sensitive_exposures(group.get("IpPermissions", []))
    broad = [item for item in broad if not item["revocable_exact_rule"]]
    if broad:
        raise RuntimeError(
            "The target group already has broad public sensitive-port access. "
            "It is intentionally left for manual review; inspect it before running this demonstration."
        )

    return {
        "endpoint": endpoint,
        "localstack_version": health.get("version"),
        "account": identity["Account"],
        "targets": {
            "iam_user": resources["iam_user"],
            "security_group_id": resources["security_group_id"],
            "security_group_name": group["GroupName"],
            "audit_bucket": resources["audit_bucket"],
        },
        "active_access_keys_before": sum(
            item["Status"] == "Active"
            for item in iam.list_access_keys(UserName=resources["iam_user"])["AccessKeyMetadata"]
        ),
        "preexisting_sensitive_exposures": soar_engine.get_public_sensitive_exposures(
            group.get("IpPermissions", [])
        ),
    }


def run_validation(output_dir: Path):
    endpoint = os.getenv("LOCALSTACK_ENDPOINT", "http://localhost:4567")
    report = {"started_at": datetime.now(timezone.utc).isoformat(), "status": "RUNNING"}
    try:
        report["preflight"] = _preflight(endpoint)
        _save(output_dir / "preflight.json", report["preflight"])

        resources, _ = soar_engine.load_config()
        iam = get_iam_client()
        ec2 = get_ec2_client()
        s3 = get_s3_client()
        group_id = resources["security_group_id"]
        username = resources["iam_user"]

        keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        if not any(key["Status"] == "Active" for key in keys) and len(keys) < 2:
            # Secret is deliberately discarded and never written to evidence.
            iam.create_access_key(UserName=username)
            report["active_access_key_prepared"] = True
        else:
            report["active_access_key_prepared"] = False

        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        permissions = group.get("IpPermissions", [])
        injected = []
        for port, cidr, ipv6 in [
            (22, "0.0.0.0/0", False),
            (22, "::/0", True),
            (3389, "0.0.0.0/0", False),
            (3306, "0.0.0.0/0", False),
        ]:
            if _authorize_if_missing(ec2, group_id, permissions, port, cidr, ipv6=ipv6):
                injected.append({"port": port, "cidr": cidr})
        report["temporary_sensitive_rules_added"] = injected

        principal = iam.get_user(UserName=username)["User"]["Arn"]
        now = datetime.now(timezone.utc).replace(microsecond=0)
        events = [
            {
                "event_id": "localstack-review-iam",
                "timestamp": now.isoformat().replace("+00:00", "Z"),
                "event_type": "IAM_POLICY_CHANGE",
                "principal_arn": principal,
                "resource_id": username,
                "source_ip": "203.0.113.50",
                "details": {"action": "AttachUserPolicy", "policy": "AdministratorAccess"},
            },
            {
                "event_id": "localstack-review-key",
                "timestamp": (now.replace(microsecond=0)).isoformat().replace("+00:00", "Z"),
                "event_type": "ACCESS_KEY_CREATED",
                "principal_arn": principal,
                "resource_id": "localstack-review-key",
                "source_ip": "203.0.113.50",
                "details": {"action": "CreateAccessKey"},
            },
            {
                "event_id": "localstack-review-network",
                "timestamp": (now.replace(microsecond=0)).isoformat().replace("+00:00", "Z"),
                "event_type": "SECURITY_GROUP_CHANGE",
                "principal_arn": principal,
                "resource_id": group_id,
                "source_ip": "203.0.113.50",
                "details": {"action": "AuthorizeSecurityGroupIngress", "port": 22, "cidr": "0.0.0.0/0"},
            },
        ]
        event_file = output_dir / "events.json"
        event_file.write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")

        # Execute twice with identical event IDs to verify separate audit keys.
        prefix = f"incidents/{now.date().isoformat()}/incident-localstack-review-iam-"
        old_keys = _incident_audit_keys(s3, resources["audit_bucket"], prefix)
        first = process_incidents(str(event_file), execute=True)
        _save(output_dir / "containment-run-1.json", first)
        second = process_incidents(str(event_file), execute=True)
        _save(output_dir / "containment-run-2.json", second)
        new_keys = _incident_audit_keys(s3, resources["audit_bucket"], prefix)
        created_keys = sorted(set(new_keys) - set(old_keys))
        _save(output_dir / "audit-key-preservation.json", {
            "previous_matching_keys": old_keys,
            "new_keys": created_keys,
            "two_unique_run_objects_created": len(created_keys) >= 2,
        })
        if len(created_keys) < 2:
            raise RuntimeError("Repeated incident processing did not create two unique audit objects.")

        # Start from a known-good bucket, inject temporary LocalStack-only drift,
        # then prove dry-run, execute, and read-back behavior. The finally block
        # restores the configured controls even if an intermediate check fails.
        bucket = resources["audit_bucket"]
        original_controls = storage_playbook._read_bucket_controls(s3, bucket)
        desired_controls = storage_playbook._load_desired()
        if original_controls != desired_controls:
            raise RuntimeError(
                "The LocalStack audit bucket is not at its configured S3 baseline; "
                "refusing to layer the remediation scenario on unknown state."
            )
        _save(output_dir / "storage-baseline.json", {
            "target": bucket,
            "controls": original_controls,
            "matches_configured_baseline": True,
        })
        storage_restored = False
        try:
            s3.delete_public_access_block(Bucket=bucket)
            s3.delete_bucket_encryption(Bucket=bucket)
            injected_controls = storage_playbook._read_bucket_controls(s3, bucket)
            injection = {
                "target": bucket,
                "scope": "LocalStack account 000000000000 only",
                "out_of_band_changes": [
                    "DELETE_PUBLIC_ACCESS_BLOCK",
                    "DELETE_DEFAULT_ENCRYPTION",
                ],
                "observed_controls_after_injection": injected_controls,
            }
            _save(output_dir / "storage-drift-injection.json", injection)
            if injected_controls == desired_controls:
                raise RuntimeError("S3 out-of-band changes did not create detectable drift.")

            storage_dry = storage_playbook.remediate_s3_bucket(execute=False)
            _save(output_dir / "storage-dry-run.json", storage_dry)
            expected_storage_actions = {
                "WOULD_SET_ALL_PUBLIC_ACCESS_BLOCKS",
                "WOULD_ENFORCE_DEFAULT_ENCRYPTION",
            }
            if storage_dry.get("status") != "DRY_RUN" or not expected_storage_actions.issubset(
                set(storage_dry.get("actions", []))
            ):
                raise RuntimeError(
                    f"S3 dry-run did not report both injected changes: {storage_dry}"
                )

            storage_exec = storage_playbook.remediate_s3_bucket(execute=True)
            _save(output_dir / "storage-execute.json", storage_exec)
            if storage_exec.get("status") != "VERIFIED":
                raise RuntimeError(f"S3 playbook did not verify: {storage_exec.get('status')}")
            storage_restored = storage_exec.get("after") == desired_controls
            storage_post = storage_playbook.remediate_s3_bucket(execute=False)
            _save(output_dir / "storage-post-check.json", storage_post)
            if not storage_restored or storage_post.get("status") != "NO_DRIFT":
                raise RuntimeError("S3 remediation failed its read-back or compliant post-check.")
            report["storage"] = {
                "out_of_band_changes": injection["out_of_band_changes"],
                "dry_run_status": storage_dry.get("status"),
                "dry_run_actions": storage_dry.get("actions", []),
                "remediation_status": storage_exec.get("status"),
                "post_check_status": storage_post.get("status"),
            }
        finally:
            # Restore the isolated test bucket to its secure baseline on every path.
            current_controls = storage_playbook._read_bucket_controls(s3, bucket)
            if current_controls != desired_controls:
                s3.put_public_access_block(
                    Bucket=bucket,
                    PublicAccessBlockConfiguration=desired_controls["public_access_block"],
                )
                s3.put_bucket_encryption(
                    Bucket=bucket,
                    ServerSideEncryptionConfiguration=desired_controls["encryption"],
                )

        with tempfile.TemporaryDirectory(prefix="soar-localstack-baseline-") as temp_dir:
            baseline_path = Path(temp_dir) / "drift-baseline.json"
            baseline = drift_healer.capture_baseline(baseline_path)
            report["drift_baseline"] = {
                "baseline_id": baseline["baseline_id"],
                "sha256": baseline["sha256"],
                "captured_at": baseline["captured_at"],
            }

            # Simulate a narrow, public DB-port change in LocalStack only.
            _authorize_if_missing(ec2, group_id, [], 5432, "0.0.0.0/0")
            pre = drift_healer.collect_state()
            _save(output_dir / "drift-pre-remediation-snapshot.json", pre)
            dry = drift_healer.heal_drift(baseline_path=baseline_path)
            _save(output_dir / "drift-dry-run.json", dry)
            healed = drift_healer.heal_drift(execute=True, baseline_path=baseline_path)
            _save(output_dir / "drift-remediation.json", healed)
            if healed.get("status") != "VERIFIED":
                # Retry a best-effort restore before reporting failure.
                healed = drift_healer.heal_drift(execute=True, baseline_path=baseline_path)
                _save(output_dir / "drift-remediation-retry.json", healed)
            post = drift_healer.heal_drift(baseline_path=baseline_path)
            _save(output_dir / "drift-post-check.json", post)
            report["drift"] = {
                "dry_run_status": dry.get("status"),
                "remediation_status": healed.get("status"),
                "post_check_status": post.get("status"),
                "out_of_band_postgres_rule_injected": True,
            }
            if dry.get("status") != "DRY_RUN" or healed.get("status") != "VERIFIED" or post.get("status") != "NO_DRIFT":
                raise RuntimeError("Drift dry-run, baseline restoration, or post-check did not pass.")

        run_statuses = [
            item.get("status")
            for result in (first, second)
            for item in result.get("results", [])
        ]
        report["containment_statuses"] = run_statuses
        if not run_statuses or any(status != "VERIFIED" for status in run_statuses):
            raise RuntimeError(f"Containment did not fully verify: {run_statuses}")

        report["status"] = "PASSED"
    except Exception as exc:
        report["status"] = "FAILED"
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        _save(output_dir / "summary.json", report)

    return report


def main():
    parser = argparse.ArgumentParser(
        description="Run the project’s reviewer follow-up scenarios against LocalStack port 4567."
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Required opt-in: mutates only the guarded LocalStack test user/group/bucket.",
    )
    args = parser.parse_args()
    if not args.execute:
        parser.error("pass --execute to opt in to the guarded LocalStack lab changes")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output_dir = ROOT / "evidence" / "localstack-validation" / run_id
    output_dir.mkdir(parents=True, exist_ok=False)
    try:
        result = run_validation(output_dir)
    except Exception as exc:
        print(json.dumps({"status": "FAILED", "error": str(exc), "evidence_dir": str(output_dir)}, indent=2))
        return 1
    print(json.dumps({"status": result["status"], "evidence_dir": str(output_dir), "summary": result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
