import copy
import json

import pytest
from botocore.exceptions import ClientError

from src import drift_healer

RESOURCES = {"iam_user": "test-user", "security_group_id": "sg-test", "audit_bucket": "audit-test"}


class FakeIAM:
    def __init__(self):
        self.policies = ["arn:policy:baseline"]
        self.keys = {"key-1": "Active"}
        self.mutations = []

    def list_attached_user_policies(self, **kwargs):
        return {"AttachedPolicies": [{"PolicyArn": p} for p in self.policies]}

    def list_access_keys(self, **kwargs):
        return {"AccessKeyMetadata": [{"AccessKeyId": k, "Status": v} for k, v in self.keys.items()]}

    def detach_user_policy(self, UserName, PolicyArn):
        self.mutations.append(("detach", PolicyArn)); self.policies.remove(PolicyArn)

    def attach_user_policy(self, UserName, PolicyArn):
        self.mutations.append(("attach", PolicyArn)); self.policies.append(PolicyArn)

    def update_access_key(self, UserName, AccessKeyId, Status):
        self.mutations.append(("key", AccessKeyId, Status)); self.keys[AccessKeyId] = Status


class FakeEC2:
    def __init__(self):
        self.ingress = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]
        self.mutations = []

    def describe_security_groups(self, GroupIds):
        return {"SecurityGroups": [{"GroupId": GroupIds[0], "IpPermissions": copy.deepcopy(self.ingress)}]}

    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        self.mutations.append("revoke")
        for p in IpPermissions: self.ingress.remove(p)

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.mutations.append("authorize")
        self.ingress.extend(copy.deepcopy(IpPermissions))


class FakeS3:
    def __init__(self):
        self.pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        self.encryption = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        self.objects = []
        self.mutations = []

    def get_public_access_block(self, Bucket):
        if self.pab is None: raise ClientError({"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": copy.deepcopy(self.pab)}

    def get_bucket_encryption(self, Bucket):
        if self.encryption is None: raise ClientError({"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError"}}, "GetBucketEncryption")
        return {"ServerSideEncryptionConfiguration": copy.deepcopy(self.encryption)}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.mutations.append("pab"); self.pab = copy.deepcopy(PublicAccessBlockConfiguration)

    def delete_public_access_block(self, Bucket): self.mutations.append("delete_pab"); self.pab = None
    def put_bucket_encryption(self, Bucket, ServerSideEncryptionConfiguration):
        self.mutations.append("encryption"); self.encryption = copy.deepcopy(ServerSideEncryptionConfiguration)
    def delete_bucket_encryption(self, Bucket): self.mutations.append("delete_encryption"); self.encryption = None
    def put_object(self, **kwargs): self.objects.append(kwargs)


def clients(): return FakeIAM(), FakeEC2(), FakeS3()


def test_capture_baseline_is_versioned_and_integrity_checked(tmp_path):
    iam, ec2, s3 = clients(); path = tmp_path / "baseline.json"
    baseline = drift_healer.capture_baseline(path, iam=iam, ec2=ec2, s3=s3, resources=RESOURCES)
    assert baseline["schema_version"] == 1
    assert baseline["sha256"]
    assert drift_healer.load_baseline(path, resources=RESOURCES)["baseline_id"] == baseline["baseline_id"]
    data = json.loads(path.read_text()); data["state"]["iam"]["attached_policy_arns"] = []
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="integrity"):
        drift_healer.load_baseline(path, resources=RESOURCES)


def test_baseline_target_mismatch_rejected(tmp_path):
    iam, ec2, s3 = clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    with pytest.raises(ValueError,match="targets"):
        drift_healer.load_baseline(path,resources={**RESOURCES,"security_group_id":"sg-other"})


def test_no_drift_is_reported_without_mutation_or_audit(tmp_path):
    iam,ec2,s3=clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    result=drift_healer.heal_drift(baseline_path=path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    assert result["status"] == "NO_DRIFT"
    assert not iam.mutations and not ec2.mutations and not s3.mutations and not s3.objects


def test_dry_run_detects_changes_without_mutation_or_audit(tmp_path):
    iam,ec2,s3=clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    iam.policies.append("arn:policy:unexpected"); iam.keys["key-2"]="Active"
    ec2.ingress.append({"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]})
    s3.pab["BlockPublicAcls"] = False
    result=drift_healer.heal_drift(baseline_path=path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    assert result["status"] == "DRY_RUN"
    assert {d["field"] for d in result["drifts"]} == {"iam.attached_policy_arns","iam.access_keys","security_group.ingress","s3.public_access_block"}
    assert not iam.mutations and not ec2.mutations and not s3.mutations and not s3.objects


def test_execute_restores_iam_sg_and_s3_and_audits(tmp_path):
    iam,ec2,s3=clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    iam.policies.append("arn:policy:unexpected"); iam.keys["key-2"]="Active"
    ec2.ingress.append({"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]})
    s3.pab["BlockPublicAcls"] = False
    s3.encryption={"Rules":[]}
    result=drift_healer.heal_drift(execute=True,baseline_path=path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    assert result["status"] == "VERIFIED"
    assert result["verification"]["compliant"] is True
    assert iam.policies == ["arn:policy:baseline"] and iam.keys["key-2"] == "Inactive"
    assert len(ec2.ingress)==1 and s3.pab["BlockPublicAcls"] is True
    assert s3.encryption["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]=="AES256"
    assert len(s3.objects)==1 and "drift-" in s3.objects[0]["Key"]


def test_missing_baseline_key_is_reported_not_claimed_restored(tmp_path):
    iam,ec2,s3=clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    del iam.keys["key-1"]
    result=drift_healer.heal_drift(execute=True,baseline_path=path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    assert result["status"] == "VERIFICATION_FAILED"
    assert any(d["field"]=="iam.access_keys" for d in result["verification"]["remaining_drift"])


def test_drift_audit_failure_is_visible(tmp_path):
    iam,ec2,s3=clients(); path=tmp_path/"baseline.json"
    drift_healer.capture_baseline(path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    ec2.ingress=[]
    def fail(**kwargs): raise RuntimeError("audit unavailable")
    s3.put_object=fail
    result=drift_healer.heal_drift(execute=True,baseline_path=path,iam=iam,ec2=ec2,s3=s3,resources=RESOURCES)
    assert result["status"] == "AUDIT_FAILED"
    assert result["audit_error"]["message"] == "audit unavailable"
