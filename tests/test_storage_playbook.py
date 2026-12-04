import copy
import json

from botocore.exceptions import ClientError

from src import storage_playbook

RESOURCES = {"audit_bucket": "lab-audit-bucket"}
DESIRED = {
    "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    "encryption": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": False}]},
}


class FakeS3:
    def __init__(self, pab=None, encryption=None, apply=True):
        self.pab = pab
        self.encryption = encryption
        self.apply = apply
        self.mutations = []
        self.audit = []

    def get_public_access_block(self, Bucket):
        if self.pab is None:
            raise ClientError({"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": copy.deepcopy(self.pab)}

    def get_bucket_encryption(self, Bucket):
        if self.encryption is None:
            raise ClientError({"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError"}}, "GetBucketEncryption")
        return {"ServerSideEncryptionConfiguration": copy.deepcopy(self.encryption)}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.mutations.append(("public_access_block", Bucket))
        if self.apply: self.pab = copy.deepcopy(PublicAccessBlockConfiguration)

    def put_bucket_encryption(self, Bucket, ServerSideEncryptionConfiguration):
        self.mutations.append(("encryption", Bucket))
        if self.apply: self.encryption = copy.deepcopy(ServerSideEncryptionConfiguration)

    def put_object(self, **kwargs): self.audit.append(kwargs)


def setup(monkeypatch):
    monkeypatch.setattr(storage_playbook, "_load_desired", lambda: copy.deepcopy(DESIRED))
    monkeypatch.setattr(storage_playbook.soar_engine, "load_config", lambda: (RESOURCES, set()))


def test_dry_run_proposes_controls_without_mutation_or_audit(monkeypatch):
    setup(monkeypatch)
    s3 = FakeS3()
    result = storage_playbook.remediate_s3_bucket(s3=s3)
    assert result["status"] == "DRY_RUN"
    assert result["actions"] == ["WOULD_SET_ALL_PUBLIC_ACCESS_BLOCKS", "WOULD_ENFORCE_DEFAULT_ENCRYPTION"]
    assert s3.mutations == [] and s3.audit == []


def test_execute_enforces_controls_verifies_and_audits(monkeypatch):
    setup(monkeypatch)
    s3 = FakeS3()
    result = storage_playbook.remediate_s3_bucket(execute=True, s3=s3)
    assert result["status"] == "VERIFIED"
    assert result["verification"]["compliant"] is True
    assert [m[0] for m in s3.mutations] == ["public_access_block", "encryption"]
    assert len(s3.audit) == 1
    assert s3.audit[0]["Bucket"] == RESOURCES["audit_bucket"]


def test_verification_failure_is_not_reported_as_success(monkeypatch):
    setup(monkeypatch)
    s3 = FakeS3(apply=False)
    result = storage_playbook.remediate_s3_bucket(execute=True, s3=s3)
    assert result["status"] == "VERIFICATION_FAILED"
    assert result["verification"]["compliant"] is False
    assert len(s3.audit) == 1


def test_compliant_bucket_has_no_mutation_but_execute_is_audited(monkeypatch):
    setup(monkeypatch)
    s3 = FakeS3(DESIRED["public_access_block"], DESIRED["encryption"])
    result = storage_playbook.remediate_s3_bucket(execute=True, s3=s3)
    assert result["status"] == "VERIFIED"
    assert s3.mutations == [] and len(s3.audit) == 1
