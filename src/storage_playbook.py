"""S3 public-access and encryption remediation for the configured LocalStack bucket."""
import argparse
import copy
import json
import sys
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from src import soar_engine
from src.aws_clients import get_s3_client


def _read_bucket_controls(s3, bucket):
    try:
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchPublicAccessBlockConfiguration":
            raise
        pab = None
    try:
        encryption = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ServerSideEncryptionConfigurationNotFoundError":
            raise
        encryption = None
    return {"public_access_block": pab, "encryption": encryption}


def _load_desired():
    path = soar_engine.ROOT / "config/s3_security_baseline.json"
    config = json.loads(path.read_text(encoding="utf-8"))
    pab = config.get("public_access_block")
    encryption = config.get("encryption")
    required = {"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"}
    if not isinstance(pab, dict) or set(pab) != required or not all(pab.values()):
        raise ValueError("S3 baseline must enable all four public-access block controls.")
    if not isinstance(encryption, dict) or not encryption.get("Rules"):
        raise ValueError("S3 baseline must define default server-side encryption.")
    return {"public_access_block": pab, "encryption": encryption}


def remediate_s3_bucket(*, execute=False, s3=None, resources=None):
    """Enforce configured public-access blocking and encryption; dry-run by default."""
    if resources is None:
        resources, _ = soar_engine.load_config()
    bucket = resources["audit_bucket"]
    desired = _load_desired()
    s3 = s3 or get_s3_client()
    retry_log = []
    before = _read_bucket_controls(s3, bucket)
    actions = []
    if before["public_access_block"] != desired["public_access_block"]:
        actions.append("SET_ALL_PUBLIC_ACCESS_BLOCKS")
    if before["encryption"] != desired["encryption"]:
        actions.append("ENFORCE_DEFAULT_ENCRYPTION")
    record = {
        "correlation_id": "storage-" + uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "S3_STORAGE_GUARDRAIL_REMEDIATION",
        "target": bucket,
        "mode": "EXECUTE" if execute else "DRY_RUN",
        "before": before,
        "desired": desired,
        "actions": [],
        "retry_log": retry_log,
        "after": None,
        "status": "NO_DRIFT" if not actions else ("DRY_RUN" if not execute else "PENDING"),
    }
    if not execute:
        record["actions"] = ["WOULD_" + action for action in actions] or ["NO_REMEDIATION_REQUIRED"]
        return record
    try:
        if "SET_ALL_PUBLIC_ACCESS_BLOCKS" in actions:
            record["actions"].append("SET_ALL_PUBLIC_ACCESS_BLOCKS")
            soar_engine.call_with_retry(
                lambda: s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=desired["public_access_block"]),
                operation_name="s3.put_public_access_block", retry_log=retry_log)
        if "ENFORCE_DEFAULT_ENCRYPTION" in actions:
            record["actions"].append("ENFORCE_DEFAULT_ENCRYPTION")
            soar_engine.call_with_retry(
                lambda: s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=desired["encryption"]),
                operation_name="s3.put_bucket_encryption", retry_log=retry_log)
        after = _read_bucket_controls(s3, bucket)
        record["after"] = after
        verified = after == desired
        record["verification"] = {"public_access_block_enabled": after["public_access_block"] == desired["public_access_block"], "default_encryption_matches": after["encryption"] == desired["encryption"], "compliant": verified}
        record["status"] = "VERIFIED" if verified else "VERIFICATION_FAILED"
    except Exception as exc:
        record["status"] = "ERROR"
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
        try:
            record["after"] = _read_bucket_controls(s3, bucket)
        except Exception as read_exc:
            record["snapshot_error"] = str(read_exc)
    try:
        record["audit_object"] = soar_engine.save_audit(s3, resources["audit_bucket"], record, retry_log=retry_log)
    except Exception as exc:
        record["audit_error"] = {"type": type(exc).__name__, "message": str(exc)}
        if record["status"] in {"VERIFIED", "NO_DRIFT"}:
            record["status"] = "AUDIT_FAILED"
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description="Enforce S3 public-access and encryption guardrails")
    parser.add_argument("--execute", action="store_true", help="Apply changes; default is dry-run")
    args = parser.parse_args(argv)
    try:
        result = remediate_s3_bucket(execute=args.execute)
        print(json.dumps(result, indent=2, default=str))
        return 0 if result["status"] in {"NO_DRIFT", "DRY_RUN", "VERIFIED"} else 1
    except Exception as exc:
        print(f"S3 STORAGE PLAYBOOK ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
