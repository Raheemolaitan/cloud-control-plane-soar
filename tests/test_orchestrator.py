from src import orchestrator
from src.retry import RetryExhaustedError


ROOT_ARN = "arn:aws:iam::000000000000:root"

RESOURCES = {
    "iam_user": "soar-test-compromised-user",
    "security_group_id": "sg-test",
    "audit_bucket": "test-audit-bucket",
}


class FakeIAM:
    def get_user(self, **kwargs):
        return {
            "User": {
                "Arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user"
            }
        }


class FakeS3:
    def __init__(self):
        self.objects = []

    def put_object(self, **kwargs):
        self.objects.append(kwargs)


def protected_incident():
    return {
        "correlation_id": "incident-protected-001",
        "event_count": 1,
        "event_ids": ["evt-root-001"],
        "event_types": ["IAM_POLICY_CHANGE"],
        "principals": [ROOT_ARN],
        "resources": ["root"],
        "source_ips": ["203.0.113.50"],
        "start_time": "2026-12-03T08:00:00Z",
        "end_time": "2026-12-03T08:00:00Z",
    }


def setup_protected_environment(monkeypatch):
    s3 = FakeS3()

    monkeypatch.setattr(
        orchestrator,
        "load_config",
        lambda: (RESOURCES, {ROOT_ARN}),
    )

    monkeypatch.setattr(
        orchestrator,
        "load_events",
        lambda path: [{"event_id": "evt-root-001"}],
    )

    monkeypatch.setattr(
        orchestrator,
        "correlate_events",
        lambda events, window_seconds: [protected_incident()],
    )

    monkeypatch.setattr(
        orchestrator,
        "get_iam_client",
        lambda: FakeIAM(),
    )

    monkeypatch.setattr(
        orchestrator,
        "get_s3_client",
        lambda: s3,
    )

    return s3


def test_protected_principal_is_blocked_and_audited(monkeypatch):
    s3 = setup_protected_environment(monkeypatch)

    def unexpected_containment(*args, **kwargs):
        raise AssertionError("Protected principal reached containment!")

    monkeypatch.setattr(
        orchestrator,
        "contain_iam_user",
        unexpected_containment,
    )

    monkeypatch.setattr(
        orchestrator,
        "contain_security_group",
        unexpected_containment,
    )

    result = orchestrator.process_incidents(
        "events/sample_events.json",
        execute=True,
    )

    incident = result["results"][0]

    assert incident["status"] == "BLOCKED_PROTECTED_PRINCIPAL"
    assert incident["mode"] == "EXECUTE"
    assert incident["audit_object"].endswith(
        f"incident-protected-001-{incident['run_id']}.json"
    )

    assert len(s3.objects) == 1
    assert s3.objects[0]["Bucket"] == "test-audit-bucket"


def test_protected_principal_dry_run_does_not_write_audit(monkeypatch):
    s3 = setup_protected_environment(monkeypatch)

    result = orchestrator.process_incidents(
        "events/sample_events.json",
        execute=False,
    )

    incident = result["results"][0]

    assert incident["status"] == "BLOCKED_PROTECTED_PRINCIPAL"
    assert "audit_object" not in incident
    assert s3.objects == []


def test_partial_containment_preserves_success_and_continues(
    monkeypatch,
):
    incident = {
        "correlation_id": "incident-partial-001",
        "event_count": 3,
        "event_ids": ["evt-001", "evt-002", "evt-003"],
        "event_types": [
            "IAM_POLICY_CHANGE",
            "ACCESS_KEY_CREATED",
            "SECURITY_GROUP_CHANGE",
        ],
        "events": [
            {"event_type": "IAM_POLICY_CHANGE", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "user"},
            {"event_type": "ACCESS_KEY_CREATED", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "key"},
            {"event_type": "SECURITY_GROUP_CHANGE", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "sg-test"},
        ],
        "principals": [
            "arn:aws:iam::000000000000:user/soar-test-compromised-user"
        ],
        "resources": [
            "soar-test-compromised-user",
            "sg-test",
        ],
        "source_ips": ["203.0.113.50"],
        "start_time": "2026-12-03T08:00:00Z",
        "end_time": "2026-12-03T08:04:00Z",
    }

    scenarios = [
        ("iam", "network"),
        ("network", "iam"),
    ]

    for successful_action, failed_action in scenarios:
        s3 = FakeS3()

        monkeypatch.setattr(
            orchestrator,
            "load_config",
            lambda: (RESOURCES, set()),
        )
        monkeypatch.setattr(
            orchestrator,
            "load_events",
            lambda path: [{"event_id": "evt-001"}],
        )
        monkeypatch.setattr(
            orchestrator,
            "correlate_events",
            lambda events, window_seconds: [incident],
        )
        monkeypatch.setattr(
            orchestrator,
            "get_iam_client",
            lambda: FakeIAM(),
        )
        monkeypatch.setattr(
            orchestrator,
            "get_s3_client",
            lambda: s3,
        )

        def successful_containment(*args, **kwargs):
            return {"status": "VERIFIED"}

        def failed_containment(*args, **kwargs):
            raise RuntimeError("Simulated AWS API failure")

        iam_function = (
            successful_containment
            if successful_action == "iam"
            else failed_containment
        )

        network_function = (
            successful_containment
            if successful_action == "network"
            else failed_containment
        )

        monkeypatch.setattr(
            orchestrator,
            "contain_iam_user",
            iam_function,
        )
        monkeypatch.setattr(
            orchestrator,
            "contain_security_group",
            network_function,
        )

        result = orchestrator.process_incidents(
            "events/sample_events.json",
            execute=True,
        )

        actual = result["results"][0]

        assert actual["status"] == "PARTIAL_CONTAINMENT"

        assert actual["containment"][successful_action]["status"] == (
            "VERIFIED"
        )

        assert actual["containment"][failed_action]["status"] == (
            "ERROR"
        )

        assert "Simulated AWS API failure" in (
            actual["containment"][failed_action]["error"]
        )

        assert len(s3.objects) == 1

        assert actual["audit_object"].endswith(
            f"incident-partial-001-{actual['run_id']}.json"
        )


def test_both_containments_fail_and_are_audited(monkeypatch):
    import json

    incident = {
        "correlation_id": "incident-both-fail-001",
        "event_count": 3,
        "event_ids": ["evt-001", "evt-002", "evt-003"],
        "event_types": [
            "IAM_POLICY_CHANGE",
            "ACCESS_KEY_CREATED",
            "SECURITY_GROUP_CHANGE",
        ],
        "events": [
            {"event_type": "IAM_POLICY_CHANGE", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "user"},
            {"event_type": "ACCESS_KEY_CREATED", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "key"},
            {"event_type": "SECURITY_GROUP_CHANGE", "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user", "resource_id": "sg-test"},
        ],
        "principals": [
            "arn:aws:iam::000000000000:user/soar-test-compromised-user"
        ],
        "resources": [
            "soar-test-compromised-user",
            "sg-test",
        ],
        "source_ips": ["203.0.113.50"],
        "start_time": "2026-12-03T08:00:00Z",
        "end_time": "2026-12-03T08:04:00Z",
    }

    s3 = FakeS3()

    monkeypatch.setattr(
        orchestrator, "load_config",
        lambda: (RESOURCES, set()),
    )
    monkeypatch.setattr(
        orchestrator, "load_events",
        lambda path: [{"event_id": "evt-001"}],
    )
    monkeypatch.setattr(
        orchestrator, "correlate_events",
        lambda events, window_seconds: [incident],
    )
    monkeypatch.setattr(
        orchestrator, "get_iam_client",
        lambda: FakeIAM(),
    )
    monkeypatch.setattr(
        orchestrator, "get_s3_client",
        lambda: s3,
    )

    def fail_iam(*args, **kwargs):
        raise RuntimeError("IAM API unavailable")

    def fail_network(*args, **kwargs):
        raise RuntimeError("EC2 API unavailable")

    monkeypatch.setattr(
        orchestrator, "contain_iam_user", fail_iam,
    )
    monkeypatch.setattr(
        orchestrator, "contain_security_group", fail_network,
    )

    result = orchestrator.process_incidents(
        "events/sample_events.json",
        execute=True,
    )

    actual = result["results"][0]

    assert actual["status"] == "CONTAINMENT_FAILED"
    assert actual["containment"]["iam"]["status"] == "ERROR"
    assert actual["containment"]["network"]["status"] == "ERROR"

    assert actual["containment"]["iam"]["error"] == (
        "IAM API unavailable"
    )
    assert actual["containment"]["network"]["error"] == (
        "EC2 API unavailable"
    )

    assert len(s3.objects) == 1

    saved = json.loads(s3.objects[0]["Body"])

    assert saved["status"] == "CONTAINMENT_FAILED"
    assert saved["containment"]["iam"]["status"] == "ERROR"
    assert saved["containment"]["network"]["status"] == "ERROR"


def test_network_event_from_another_principal_does_not_trigger_action(monkeypatch):
    configured = "arn:aws:iam::000000000000:user/soar-test-compromised-user"
    events = [
        {"event_id": "iam", "event_type": "IAM_POLICY_CHANGE",
         "principal_arn": configured, "resource_id": "user", "source_ip": "203.0.113.1"},
        {"event_id": "sg", "event_type": "SECURITY_GROUP_CHANGE",
         "principal_arn": "arn:aws:iam::000000000000:user/other",
         "resource_id": "sg-test", "source_ip": "203.0.113.1"},
    ]
    incident = {
        "correlation_id": "incident-cross-principal", "event_ids": ["iam", "sg"],
        "event_count": 2, "event_types": ["IAM_POLICY_CHANGE", "SECURITY_GROUP_CHANGE"],
        "principals": [configured, "arn:aws:iam::000000000000:user/other"],
        "resources": ["user", "sg-test"], "source_ips": ["203.0.113.1"],
        "start_time": "2026-12-03T08:00:00Z", "end_time": "2026-12-03T08:01:00Z",
    }
    monkeypatch.setattr(orchestrator, "load_config", lambda: (RESOURCES, set()))
    monkeypatch.setattr(orchestrator, "load_events", lambda path: events)
    monkeypatch.setattr(orchestrator, "correlate_events", lambda *args, **kwargs: [incident])
    monkeypatch.setattr(orchestrator, "get_iam_client", lambda: FakeIAM())
    monkeypatch.setattr(orchestrator, "get_s3_client", lambda: FakeS3())
    monkeypatch.setattr(orchestrator, "contain_iam_user", lambda *a, **k: {"status": "VERIFIED"})

    def unexpected_network(*args, **kwargs):
        raise AssertionError("Other principal's security-group signal triggered remediation")

    monkeypatch.setattr(orchestrator, "contain_security_group", unexpected_network)
    result = orchestrator.process_incidents("ignored", execute=True)
    assert result["results"][0]["containment"] == {"iam": {"status": "VERIFIED"}}


def test_network_event_for_another_resource_does_not_trigger_action(monkeypatch):
    configured = "arn:aws:iam::000000000000:user/soar-test-compromised-user"
    events = [
        {"event_id": "sg-other", "event_type": "SECURITY_GROUP_CHANGE",
         "principal_arn": configured, "resource_id": "sg-unconfigured", "source_ip": "203.0.113.1"},
    ]
    incident = {
        "correlation_id": "incident-wrong-resource", "event_ids": ["sg-other"],
        "event_count": 1, "event_types": ["SECURITY_GROUP_CHANGE"],
        "principals": [configured], "resources": ["sg-unconfigured", "sg-test"],
        "source_ips": ["203.0.113.1"], "start_time": "2026-12-03T08:00:00Z",
        "end_time": "2026-12-03T08:00:00Z",
    }
    monkeypatch.setattr(orchestrator, "load_config", lambda: (RESOURCES, set()))
    monkeypatch.setattr(orchestrator, "load_events", lambda path: events)
    monkeypatch.setattr(orchestrator, "correlate_events", lambda *args, **kwargs: [incident])
    monkeypatch.setattr(orchestrator, "get_iam_client", lambda: FakeIAM())
    monkeypatch.setattr(orchestrator, "contain_security_group",
                        lambda **kwargs: (_ for _ in ()).throw(AssertionError("Wrong security group triggered remediation")))

    result = orchestrator.process_incidents("ignored", execute=False)
    assert result["results"][0]["containment"] == {}
    assert result["results"][0]["status"] == "NO_ACTION"


def test_exhausted_retry_metadata_is_preserved_in_incident_audit(monkeypatch):
    import json

    event = {"event_id": "sg", "event_type": "SECURITY_GROUP_CHANGE",
             "principal_arn": "arn:aws:iam::000000000000:user/soar-test-compromised-user",
             "resource_id": "sg-test", "source_ip": "203.0.113.1"}
    incident = {
        "correlation_id": "incident-retries", "event_ids": ["sg"],
        "event_count": 1, "event_types": ["SECURITY_GROUP_CHANGE"],
        "principals": [event["principal_arn"]], "resources": ["sg-test"],
        "source_ips": ["203.0.113.1"], "start_time": "2026-12-03T08:00:00Z",
        "end_time": "2026-12-03T08:00:00Z",
    }
    s3 = FakeS3()
    monkeypatch.setattr(orchestrator, "load_config", lambda: (RESOURCES, set()))
    monkeypatch.setattr(orchestrator, "load_events", lambda path: [event])
    monkeypatch.setattr(orchestrator, "correlate_events", lambda *args, **kwargs: [incident])
    monkeypatch.setattr(orchestrator, "get_iam_client", lambda: FakeIAM())
    monkeypatch.setattr(orchestrator, "get_s3_client", lambda: s3)
    error = RetryExhaustedError("ec2.revoke_security_group_ingress", 7, [1, 2, 4, 8, 16, 32], RuntimeError("throttled"))
    monkeypatch.setattr(orchestrator, "contain_security_group", lambda **kwargs: (_ for _ in ()).throw(error))

    result = orchestrator.process_incidents("ignored", execute=True)
    audit = json.loads(s3.objects[0]["Body"])
    expected = {
        "operation": "ec2.revoke_security_group_ingress", "attempts": 7,
        "delays_seconds": [1, 2, 4, 8, 16, 32],
    }
    assert result["results"][0]["containment"]["network"]["retry_exhausted"] == expected
    assert audit["containment"]["network"]["retry_exhausted"] == expected



def test_repeated_incident_audits_use_unique_run_keys(monkeypatch):
    s3 = setup_protected_environment(monkeypatch)
    result1 = orchestrator.process_incidents("events/sample_events.json", execute=True)
    result2 = orchestrator.process_incidents("events/sample_events.json", execute=True)
    first = result1["results"][0]
    second = result2["results"][0]
    assert first["run_id"] != second["run_id"]
    assert first["audit_object"] != second["audit_object"]
    assert len(s3.objects) == 2
    assert {obj["Key"] for obj in s3.objects} == {first["audit_object"], second["audit_object"]}
