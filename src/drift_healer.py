"""Baseline-driven drift detection and narrowly scoped remediation for the lab.

The baseline is an operator-approved local JSON file. Execution always targets
only the IAM user, security group, and audit bucket named in project config.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from botocore.exceptions import ClientError

from src import soar_engine
from src.aws_clients import get_ec2_client, get_iam_client, get_s3_client
from src.retry import RetryExhaustedError

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = ROOT / "config/drift_baseline.json"
SCHEMA_VERSION = 1


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value):
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _normal_permissions(perms):
    """Canonicalize nested AWS IpPermissions for stable comparison."""
    normalized = []
    for permission in perms:
        item = copy.deepcopy(permission)
        for key in ("IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"):
            if key in item:
                item[key] = sorted(item[key], key=_canonical)
        normalized.append(item)
    return sorted(normalized, key=_canonical)


def _read_s3_control(s3, bucket):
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


def collect_state(iam=None, ec2=None, s3=None, resources=None):
    """Read the complete managed configuration for the configured lab targets."""
    if resources is None:
        resources, _ = soar_engine.load_config()
    iam = iam or get_iam_client()
    ec2 = ec2 or get_ec2_client()
    s3 = s3 or get_s3_client()
    username = resources["iam_user"]
    group_id = resources["security_group_id"]
    bucket = resources["audit_bucket"]

    attached = iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
    keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    return {
        "targets": {"iam_user": username, "security_group_id": group_id, "bucket": bucket},
        "iam": {
            "attached_policy_arns": sorted(p["PolicyArn"] for p in attached),
            "access_keys": {k["AccessKeyId"]: k["Status"] for k in sorted(keys, key=lambda x: x["AccessKeyId"])},
        },
        "security_group": {"ingress": _normal_permissions(group.get("IpPermissions", []))},
        "s3": _read_s3_control(s3, bucket),
    }


def capture_baseline(path=DEFAULT_BASELINE, *, iam=None, ec2=None, s3=None, resources=None):
    """Capture the current configuration as a versioned, hashed baseline."""
    state = collect_state(iam=iam, ec2=ec2, s3=s3, resources=resources)
    baseline = {
        "schema_version": SCHEMA_VERSION,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "baseline_id": "baseline-" + uuid.uuid4().hex,
        "state": state,
        "sha256": _digest(state),
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return baseline


def load_baseline(path=DEFAULT_BASELINE, resources=None):
    path = Path(path)
    baseline = json.loads(path.read_text(encoding="utf-8"))
    if baseline.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported drift baseline schema version.")
    state = baseline.get("state")
    if not isinstance(state, dict) or baseline.get("sha256") != _digest(state):
        raise ValueError("Drift baseline integrity check failed.")
    if resources is None:
        resources, _ = soar_engine.load_config()
    expected = {"iam_user": resources["iam_user"], "security_group_id": resources["security_group_id"], "bucket": resources["audit_bucket"]}
    if state.get("targets") != expected:
        raise ValueError("Baseline targets do not exactly match configured lab resources.")
    return baseline


def compare_state(current, desired):
    drifts = []
    current_keys = current["iam"]["access_keys"]
    wanted_keys = desired["iam"]["access_keys"]
    # Access keys cannot be deleted by IAM. Match every baseline key exactly,
    # and require any post-baseline key to be inactive (contained).
    key_drift = {k: current_keys.get(k) for k in wanted_keys if current_keys.get(k) != wanted_keys[k]}
    key_drift.update({k: status for k, status in current_keys.items() if k not in wanted_keys and status == "Active"})
    for path, cur, want in [
        ("iam.attached_policy_arns", current["iam"]["attached_policy_arns"], desired["iam"]["attached_policy_arns"]),
        ("iam.access_keys", key_drift, {}),
        ("security_group.ingress", current["security_group"]["ingress"], desired["security_group"]["ingress"]),
        ("s3.public_access_block", current["s3"]["public_access_block"], desired["s3"]["public_access_block"]),
        ("s3.encryption", current["s3"]["encryption"], desired["s3"]["encryption"]),
    ]:
        if cur != want:
            drifts.append({"field": path, "current": cur, "baseline": want})
    return drifts


def _retry(fn, name, log):
    return soar_engine.call_with_retry(fn, name, log)


def _restore_iam(iam, username, current, desired, log):
    want_policies = set(desired["iam"]["attached_policy_arns"])
    have_policies = set(current["iam"]["attached_policy_arns"])
    for arn in sorted(have_policies - want_policies):
        _retry(lambda arn=arn: iam.detach_user_policy(UserName=username, PolicyArn=arn), "iam.detach_user_policy", log)
    for arn in sorted(want_policies - have_policies):
        _retry(lambda arn=arn: iam.attach_user_policy(UserName=username, PolicyArn=arn), "iam.attach_user_policy", log)

    wanted_keys = desired["iam"]["access_keys"]
    current_keys = current["iam"]["access_keys"]
    for key_id, status in sorted(current_keys.items()):
        target_status = wanted_keys.get(key_id, "Inactive")
        if status != target_status:
            _retry(lambda key_id=key_id, target_status=target_status: iam.update_access_key(UserName=username, AccessKeyId=key_id, Status=target_status), "iam.update_access_key", log)
    # Missing baseline key IDs cannot be recreated; verification reports that irreversible drift.


def _restore_sg(ec2, group_id, current, desired, log):
    have = {_canonical(p): p for p in current["security_group"]["ingress"]}
    want = {_canonical(p): p for p in desired["security_group"]["ingress"]}
    for key in sorted(have.keys() - want.keys()):
        _retry(lambda p=have[key]: ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[p]), "ec2.revoke_security_group_ingress", log)
    for key in sorted(want.keys() - have.keys()):
        _retry(lambda p=want[key]: ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[p]), "ec2.authorize_security_group_ingress", log)


def _restore_s3(s3, bucket, current, desired, log):
    want_pab = desired["s3"]["public_access_block"]
    have_pab = current["s3"]["public_access_block"]
    if want_pab is None:
        if have_pab is not None:
            _retry(lambda: s3.delete_public_access_block(Bucket=bucket), "s3.delete_public_access_block", log)
    elif have_pab != want_pab:
        _retry(lambda: s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=want_pab), "s3.put_public_access_block", log)

    want_enc = desired["s3"]["encryption"]
    have_enc = current["s3"]["encryption"]
    if want_enc is None:
        if have_enc is not None:
            _retry(lambda: s3.delete_bucket_encryption(Bucket=bucket), "s3.delete_bucket_encryption", log)
    elif have_enc != want_enc:
        _retry(lambda: s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=want_enc), "s3.put_bucket_encryption", log)


def heal_drift(*, execute=False, baseline_path=DEFAULT_BASELINE, iam=None, ec2=None, s3=None, resources=None):
    """Compare current state to baseline; optionally remediate and verify."""
    if resources is None:
        resources, _ = soar_engine.load_config()
    baseline = load_baseline(baseline_path, resources=resources)
    iam = iam or get_iam_client(); ec2 = ec2 or get_ec2_client(); s3 = s3 or get_s3_client()
    retry_log=[]
    before = collect_state(iam=iam, ec2=ec2, s3=s3, resources=resources)
    drifts = compare_state(before, baseline["state"])
    record={"correlation_id":"drift-"+uuid.uuid4().hex,"timestamp":datetime.now(timezone.utc).isoformat(),"action":"DRIFT_HEALING","baseline_id":baseline["baseline_id"],"baseline_sha256":baseline["sha256"],"mode":"EXECUTE" if execute else "DRY_RUN","targets":baseline["state"]["targets"],"before":before,"drifts":drifts,"actions":[],"retry_log":retry_log,"after":None,"status":"NO_DRIFT" if not drifts else ("DRY_RUN" if not execute else "PENDING")}
    if drifts and not execute:
        record["actions"]=["WOULD_RESTORE_BASELINE"]
        return record
    if execute and drifts:
        try:
            _restore_iam(iam, resources["iam_user"], before, baseline["state"], retry_log)
            _restore_sg(ec2, resources["security_group_id"], before, baseline["state"], retry_log)
            _restore_s3(s3, resources["audit_bucket"], before, baseline["state"], retry_log)
            record["actions"]=["BASELINE_RESTORATION_ATTEMPTED"]
            after=collect_state(iam=iam, ec2=ec2, s3=s3, resources=resources)
            record["after"]=after
            remaining=compare_state(after, baseline["state"])
            record["verification"]={"compliant":not remaining,"remaining_drift":remaining}
            record["status"]="VERIFIED" if not remaining else "VERIFICATION_FAILED"
        except Exception as exc:
            record["status"]="ERROR"
            record["error"]={"type":type(exc).__name__,"message":str(exc)}
            try: record["after"]=collect_state(iam=iam,ec2=ec2,s3=s3,resources=resources)
            except Exception as snap_exc: record["snapshot_error"]=str(snap_exc)
    if execute:
        try:
            record["audit_object"]=soar_engine.save_audit(s3,resources["audit_bucket"],record,retry_log=retry_log)
        except Exception as exc:
            record["audit_error"]={"type":type(exc).__name__,"message":str(exc)}
            if record["status"] in {"VERIFIED","NO_DRIFT"}: record["status"]="AUDIT_FAILED"
    return record


def main(argv=None):
    parser=argparse.ArgumentParser(description="Detect and restore configured lab resources to a reviewed baseline")
    parser.add_argument("--baseline",default=str(DEFAULT_BASELINE))
    parser.add_argument("--capture-baseline",action="store_true",help="Capture current configured resources as the baseline")
    parser.add_argument("--execute",action="store_true",help="Apply drift corrections; default is dry-run")
    args=parser.parse_args(argv)
    try:
        if args.capture_baseline:
            baseline=capture_baseline(args.baseline)
            print(json.dumps({"status":"BASELINE_CAPTURED","baseline_id":baseline["baseline_id"],"sha256":baseline["sha256"],"path":args.baseline},indent=2))
            return 0
        result=heal_drift(execute=args.execute,baseline_path=args.baseline)
        print(json.dumps(result,indent=2,default=str))
        return 0 if result["status"] in {"NO_DRIFT","DRY_RUN","VERIFIED"} else 1
    except Exception as exc:
        print(f"DRIFT HEALER ERROR: {type(exc).__name__}: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
