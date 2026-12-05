from src import soar_engine


class FakeIAM:
    class exceptions:
        class NoSuchEntityException(Exception):
            pass

    def __init__(self, arn, policies=None, keys=None):
        self.arn = arn
        self.policies = policies or []
        self.keys = keys or []
        self.mutations = []

    def get_user(self, **kwargs):
        return {"User": {"Arn": self.arn}}

    def list_attached_user_policies(self, **kwargs):
        return {"AttachedPolicies": self.policies}

    def list_access_keys(self, **kwargs):
        return {"AccessKeyMetadata": self.keys}

    def get_policy(self, **kwargs):
        raise self.exceptions.NoSuchEntityException()

    def create_policy(self, **kwargs):
        self.mutations.append("create_policy")

    def attach_user_policy(self, **kwargs):
        self.mutations.append("attach_user_policy")

    def update_access_key(self, **kwargs):
        self.mutations.append("update_access_key")


class FakeEC2:
    def __init__(self, ingress=None):
        self.ingress = ingress or []
        self.mutations = []

    def describe_security_groups(self, **kwargs):
        return {
            "SecurityGroups": [{
                "GroupName": "SOAR-Test-Exposed-SG",
                "IpPermissions": self.ingress,
            }]
        }

    def revoke_security_group_ingress(self, **kwargs):
        self.mutations.append("revoke_security_group_ingress")


class FakeS3:
    def put_object(self, **kwargs):
        raise AssertionError("Dry-run must not write an audit object.")


def test_unapproved_iam_user_is_rejected():
    try:
        soar_engine.contain_iam_user(
            "unapproved-test-user",
            execute=True,
        )
    except ValueError as exc:
        assert "configured test IAM user" in str(exc)
    else:
        raise AssertionError("Unapproved user was accepted.")


def test_protected_principal_is_blocked(monkeypatch):
    root_arn = "arn:aws:iam::000000000000:root"

    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: (
            {"iam_user": "soar-test-compromised-user"},
            {root_arn},
        ),
    )

    iam = FakeIAM(root_arn)

    monkeypatch.setattr(
        soar_engine,
        "get_iam_client",
        lambda: iam,
    )
    monkeypatch.setattr(
        soar_engine,
        "get_s3_client",
        lambda: FakeS3(),
    )

    result = soar_engine.contain_iam_user(
        "soar-test-compromised-user",
        execute=True,
    )

    assert result["status"] == "BLOCKED_PROTECTED_PRINCIPAL"
    assert result["principal"] == root_arn
    assert iam.mutations == []


def test_iam_dry_run_makes_no_changes(monkeypatch):
    username = "soar-test-compromised-user"
    arn = f"arn:aws:iam::000000000000:user/{username}"

    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: ({"iam_user": username, "audit_bucket": "test"}, set()),
    )

    iam = FakeIAM(arn)

    monkeypatch.setattr(
        soar_engine,
        "get_iam_client",
        lambda: iam,
    )
    monkeypatch.setattr(
        soar_engine,
        "get_s3_client",
        lambda: FakeS3(),
    )

    result = soar_engine.contain_iam_user(username, execute=False)

    assert result["status"] == "DRY_RUN"
    assert "WOULD_ATTACH_DENY_ALL" in result["actions"]
    assert iam.mutations == []


def test_network_dry_run_makes_no_changes(monkeypatch):
    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: (
            {"security_group_id": "sg-test", "audit_bucket": "test"},
            set(),
        ),
    )

    public_ssh = [{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }]

    ec2 = FakeEC2(public_ssh)

    monkeypatch.setattr(
        soar_engine,
        "get_ec2_client",
        lambda: ec2,
    )
    monkeypatch.setattr(
        soar_engine,
        "get_s3_client",
        lambda: FakeS3(),
    )

    result = soar_engine.contain_security_group(execute=False)

    assert result["status"] == "DRY_RUN"
    assert result["before"]["ssh_exposed"] is True
    assert result["actions"] == ["WOULD_REMOVE_PUBLIC_SSH_RULE"]
    assert ec2.mutations == []


def test_network_recognises_public_ssh_already_absent(monkeypatch):
    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: (
            {"security_group_id": "sg-test", "audit_bucket": "test"},
            set(),
        ),
    )

    ec2 = FakeEC2([])

    monkeypatch.setattr(
        soar_engine,
        "get_ec2_client",
        lambda: ec2,
    )
    monkeypatch.setattr(
        soar_engine,
        "get_s3_client",
        lambda: FakeS3(),
    )

    result = soar_engine.contain_security_group(execute=False)

    assert result["status"] == "DRY_RUN"
    assert result["before"]["ssh_exposed"] is False
    assert result["actions"] == ["NO_PUBLIC_SENSITIVE_RULES_FOUND"]
    assert ec2.mutations == []


class StatefulNetworkEC2:
    def __init__(self, ingress):
        self.ingress = ingress
        self.mutations = []

    def describe_security_groups(self, **kwargs):
        return {
            "SecurityGroups": [{
                "GroupName": "SOAR-Test-Exposed-SG",
                "IpPermissions": self.ingress,
            }]
        }

    def revoke_security_group_ingress(self, **kwargs):
        self.mutations.append(kwargs)

        for revoked in kwargs["IpPermissions"]:
            for permission in self.ingress:
                if permission["IpProtocol"] != revoked["IpProtocol"]:
                    continue

                if permission["IpProtocol"] != "-1":
                    if (
                        permission.get("FromPort") != revoked.get("FromPort")
                        or permission.get("ToPort") != revoked.get("ToPort")
                    ):
                        continue

                for item in revoked.get("IpRanges", []):
                    permission["IpRanges"] = [
                        r for r in permission.get("IpRanges", [])
                        if r.get("CidrIp") != item.get("CidrIp")
                    ]

                for item in revoked.get("Ipv6Ranges", []):
                    permission["Ipv6Ranges"] = [
                        r for r in permission.get("Ipv6Ranges", [])
                        if r.get("CidrIpv6") != item.get("CidrIpv6")
                    ]


class RecordingS3:
    def __init__(self):
        self.objects = []

    def put_object(self, **kwargs):
        self.objects.append(kwargs)


def test_network_execute_removes_public_ipv4_and_ipv6_ssh(monkeypatch):
    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: ({
            "security_group_id": "sg-test",
            "audit_bucket": "test-audit-bucket",
        }, set()),
    )

    ingress = [{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [
            {"CidrIp": "0.0.0.0/0"},
            {"CidrIp": "10.0.0.0/8"},
        ],
        "Ipv6Ranges": [
            {"CidrIpv6": "::/0"},
            {"CidrIpv6": "2001:db8::/32"},
        ],
    }]

    ec2 = StatefulNetworkEC2(ingress)
    s3 = RecordingS3()

    monkeypatch.setattr(
        soar_engine, "get_ec2_client", lambda: ec2
    )
    monkeypatch.setattr(
        soar_engine, "get_s3_client", lambda: s3
    )

    result = soar_engine.contain_security_group(execute=True)

    assert result["status"] == "VERIFIED"
    assert result["before"]["ssh_exposed"] is True
    assert result["after"]["ssh_exposed"] is False
    assert result["verification"]["public_ssh_removed"] is True

    remaining = ec2.ingress[0]

    assert remaining["IpRanges"] == [
        {"CidrIp": "10.0.0.0/8"}
    ]
    assert remaining["Ipv6Ranges"] == [
        {"CidrIpv6": "2001:db8::/32"}
    ]

    assert len(ec2.mutations) == 1
    assert len(s3.objects) == 1


def test_network_preserves_non_ssh_and_private_rules(monkeypatch):
    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: ({
            "security_group_id": "sg-test",
            "audit_bucket": "test-audit-bucket",
        }, set()),
    )

    ingress = [
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
        },
        {
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        },
    ]

    ec2 = StatefulNetworkEC2(ingress)
    s3 = RecordingS3()

    monkeypatch.setattr(
        soar_engine, "get_ec2_client", lambda: ec2
    )
    monkeypatch.setattr(
        soar_engine, "get_s3_client", lambda: s3
    )

    result = soar_engine.contain_security_group(execute=True)

    assert result["status"] == "VERIFIED"
    assert result["before"]["ssh_exposed"] is False
    assert ec2.mutations == []
    assert len(ec2.ingress) == 2
    assert ec2.ingress[0]["IpRanges"] == [
        {"CidrIp": "10.0.0.0/8"}
    ]
    assert ec2.ingress[1]["FromPort"] == 443
    assert len(s3.objects) == 1


def test_network_broad_tcp_rule_is_left_intact_for_manual_review(monkeypatch):
    monkeypatch.setattr(
        soar_engine,
        "load_config",
        lambda: ({"security_group_id": "sg-test", "audit_bucket": "test"}, set()),
    )
    broad = [{
        "IpProtocol": "tcp", "FromPort": 20, "ToPort": 25,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }]
    ec2 = StatefulNetworkEC2(broad)
    monkeypatch.setattr(soar_engine, "get_ec2_client", lambda: ec2)
    monkeypatch.setattr(soar_engine, "get_s3_client", lambda: RecordingS3())

    result = soar_engine.contain_security_group(execute=True)

    assert result["status"] == "VERIFICATION_FAILED"
    assert result["before"]["ssh_exposed"] is True
    assert result["before"]["unresolved_public_ssh"] is True
    assert result["verification"]["manual_review_required"] is True
    assert result["actions"] == ["BROAD_PUBLIC_SSH_REQUIRES_MANUAL_REVIEW"]
    assert ec2.mutations == []
    assert broad[0]["FromPort"] == 20
    assert broad[0]["ToPort"] == 25


def test_all_protocol_public_rule_is_not_revoked(monkeypatch):
    rule = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert soar_engine.get_public_ssh_revoke_permissions(rule) == []
    assert soar_engine.has_public_ssh_access(rule) is True
    assert soar_engine.has_unresolved_public_ssh(rule) is True



def test_iam_dry_run_reports_currently_attached_policy_and_inactive_keys(monkeypatch):
    username = "soar-test-compromised-user"
    arn = f"arn:aws:iam::000000000000:user/{username}"
    policy_arn = "arn:aws:iam::000000000000:policy/" + soar_engine.POLICY_NAME
    monkeypatch.setattr(soar_engine, "load_config", lambda: ({"iam_user": username, "audit_bucket": "test"}, set()))
    iam = FakeIAM(arn, policies=[{"PolicyArn": policy_arn}], keys=[{"AccessKeyId": "key-inactive", "Status": "Inactive"}])
    monkeypatch.setattr(soar_engine, "get_iam_client", lambda: iam)
    monkeypatch.setattr(soar_engine, "get_s3_client", lambda: FakeS3())
    result = soar_engine.contain_iam_user(username, execute=False)
    assert "DENY_ALL_POLICY_ALREADY_ATTACHED" in result["actions"]
    assert "WOULD_ATTACH_DENY_ALL" not in result["actions"]
    assert "NO_ACTIVE_ACCESS_KEYS" in result["actions"]
    assert iam.mutations == []


def test_network_execute_removes_public_rdp_and_database_ports(monkeypatch):
    monkeypatch.setattr(soar_engine, "load_config", lambda: ({"security_group_id": "sg-test", "audit_bucket": "test-audit-bucket"}, set()))
    ports = [3389, 3306, 5432]
    ingress = [{"IpProtocol":"tcp","FromPort":p,"ToPort":p,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]} for p in ports]
    ec2 = StatefulNetworkEC2(ingress)
    s3 = RecordingS3()
    monkeypatch.setattr(soar_engine, "get_ec2_client", lambda: ec2)
    monkeypatch.setattr(soar_engine, "get_s3_client", lambda: s3)
    result = soar_engine.contain_security_group(execute=True)
    assert result["status"] == "VERIFIED"
    assert {e["port"] for e in result["before"]["sensitive_exposures"]} == set(ports)
    assert result["verification"]["sensitive_admin_access_removed"] is True
    assert all(not rule.get("IpRanges") and not rule.get("Ipv6Ranges") for rule in ec2.ingress)
    assert len(ec2.mutations) == 3


def test_broad_rdp_range_is_preserved_for_manual_review(monkeypatch):
    monkeypatch.setattr(soar_engine, "load_config", lambda: ({"security_group_id": "sg-test", "audit_bucket": "test-audit-bucket"}, set()))
    ingress = [{"IpProtocol":"tcp","FromPort":3388,"ToPort":3390,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]
    ec2=StatefulNetworkEC2(ingress)
    monkeypatch.setattr(soar_engine,"get_ec2_client",lambda:ec2)
    monkeypatch.setattr(soar_engine,"get_s3_client",lambda:RecordingS3())
    result=soar_engine.contain_security_group(execute=True)
    assert result["status"] == "VERIFICATION_FAILED"
    assert result["before"]["sensitive_exposures"] == [{"port":3389,"service":"RDP","protocol":"tcp","revocable_exact_rule":False}]
    assert result["verification"]["manual_review_required"] is True
    assert ec2.mutations == []
