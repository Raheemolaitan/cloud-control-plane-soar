import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from correlator import (
    EventValidationError,
    correlate_events,
    load_allowlist,
    load_events,
)


def make_event(event_id, timestamp, event_type="IAM_POLICY_CHANGE"):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "principal_arn": "arn:aws:iam::000000000000:user/test-attacker",
        "resource_id": "test-resource",
        "source_ip": "203.0.113.50",
        "details": {"action": "TestAction"},
    }


def test_events_with_shared_identifiers_are_correlated():
    events = [
        make_event("evt-001", "2026-11-30T10:00:00Z"),
        make_event("evt-002", "2026-11-30T10:02:00Z"),
        make_event("evt-003", "2026-11-30T10:04:00Z"),
    ]

    file_events = write_events(events)
    loaded = load_events(file_events)

    incidents = correlate_events(loaded, window_seconds=300)

    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 3


def test_events_outside_window_are_separate():
    events = [
        make_event("evt-001", "2026-11-30T10:00:00Z"),
        make_event("evt-002", "2026-11-30T10:02:00Z"),
    ]

    file_events = write_events(events)
    loaded = load_events(file_events)

    incidents = correlate_events(loaded, window_seconds=60)

    assert len(incidents) == 2


def test_duplicate_event_ids_are_removed(tmp_path):
    events = [
        make_event("evt-001", "2026-11-30T10:00:00Z"),
        make_event("evt-001", "2026-11-30T10:00:00Z"),
    ]

    path = tmp_path / "duplicates.json"
    path.write_text(json.dumps(events), encoding="utf-8")

    loaded = load_events(path)

    assert len(loaded) == 1


def test_missing_required_field_is_rejected(tmp_path):
    event = make_event("evt-001", "2026-11-30T10:00:00Z")
    del event["source_ip"]

    path = tmp_path / "invalid.json"
    path.write_text(json.dumps([event]), encoding="utf-8")

    with pytest.raises(EventValidationError):
        load_events(path)


def test_timestamp_without_timezone_is_rejected(tmp_path):
    event = make_event("evt-001", "2026-11-30T10:00:00")

    path = tmp_path / "invalid_time.json"
    path.write_text(json.dumps([event]), encoding="utf-8")

    with pytest.raises(EventValidationError):
        load_events(path)


def test_root_principal_is_in_protected_allowlist():
    allowlist_path = Path("config/allowlist.json")
    protected = load_allowlist(allowlist_path)

    assert "arn:aws:iam::000000000000:root" in protected


def write_events(events):
    import tempfile

    handle = tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        encoding="utf-8",
        delete=False,
    )

    json.dump(events, handle)
    handle.close()

    return Path(handle.name)
