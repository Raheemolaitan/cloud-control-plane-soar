#!/usr/bin/env python3

import argparse
import json
import sys

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


class EventValidationError(ValueError):
    """Raised when a security event fails schema validation."""


REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "event_type",
    "principal_arn",
    "resource_id",
    "source_ip",
    "details",
}

ALLOWED_EVENT_TYPES = {
    "IAM_POLICY_CHANGE",
    "ACCESS_KEY_CREATED",
    "ACCESS_KEY_DEACTIVATED",
    "SECURITY_GROUP_CHANGE",
    "S3_BUCKET_POLICY_CHANGE",
    "GUARDDUTY_FINDING",
}


def parse_timestamp(value):
    if not isinstance(value, str):
        raise EventValidationError("timestamp must be a string")

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EventValidationError("Invalid ISO-8601 timestamp") from exc

    if parsed.tzinfo is None:
        raise EventValidationError(
            "timestamp must include a timezone"
        )

    return parsed.astimezone(timezone.utc)


def validate_event(event):
    if not isinstance(event, dict):
        raise EventValidationError("Each event must be a JSON object")

    missing = REQUIRED_FIELDS - event.keys()

    if missing:
        raise EventValidationError(
            f"Missing required fields: {sorted(missing)}"
        )

    if not isinstance(event["event_id"], str) or not event["event_id"].strip():
        raise EventValidationError("event_id must be a non-empty string")

    if event["event_type"] not in ALLOWED_EVENT_TYPES:
        raise EventValidationError("Unsupported event_type")

    if not isinstance(event["details"], dict):
        raise EventValidationError("details must be a JSON object")

    for field in ("principal_arn", "resource_id", "source_ip"):
        value = event[field]

        if value is not None and (
            not isinstance(value, str) or not value.strip()
        ):
            raise EventValidationError(
                f"{field} must be a non-empty string or null"
            )

    if not any(
        event[field]
        for field in ("principal_arn", "resource_id", "source_ip")
    ):
        raise EventValidationError(
            "Event must contain at least one correlation identifier"
        )

    event["_parsed_timestamp"] = parse_timestamp(event["timestamp"])

    return event


def correlation_keys(event):
    """Return the identifiers used to connect related events."""

    return {
        f"principal:{event['principal_arn']}"
        for _ in [0] if event["principal_arn"]
    } | {
        f"resource:{event['resource_id']}"
        for _ in [0] if event["resource_id"]
    } | {
        f"source_ip:{event['source_ip']}"
        for _ in [0] if event["source_ip"]
    }


def load_events(path):
    try:
        with open(path, "r", encoding="utf-8") as file:
            events = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise EventValidationError(
            f"Cannot read event file: {exc}"
        ) from exc

    if not isinstance(events, list):
        raise EventValidationError(
            "Event file must contain a JSON array"
        )

    validated = []
    seen_ids = set()

    for event in events:
        validated_event = validate_event(event)

        event_id = validated_event["event_id"]

        if event_id in seen_ids:
            continue

        seen_ids.add(event_id)
        validated.append(validated_event)

    return validated


def load_allowlist(path):
    try:
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise EventValidationError(
            f"Cannot read allowlist: {exc}"
        ) from exc

    principals = data.get("protected_principals")

    if not isinstance(principals, list):
        raise EventValidationError(
            "protected_principals must be a list"
        )

    if not all(
        isinstance(item, str) and item.strip()
        for item in principals
    ):
        raise EventValidationError(
            "Every protected principal must be a non-empty string"
        )

    return set(principals)


def correlate_events(events, window_seconds=300):
    """
    Group events sharing an identifier within a bounded time window.

    An incident cannot span more than window_seconds from its
    earliest to latest event.
    """

    if not isinstance(window_seconds, int) or window_seconds <= 0:
        raise ValueError("window_seconds must be a positive integer")

    ordered = sorted(
        events,
        key=lambda item: item["_parsed_timestamp"]
    )

    incidents = []

    for event in ordered:
        event_time = event["_parsed_timestamp"]
        event_keys = correlation_keys(event)

        matching = []

        for index, incident in enumerate(incidents):
            incident_keys = incident["_keys"]

            first_time = incident["_first_time"]

            within_window = (
                (event_time - first_time).total_seconds()
                <= window_seconds
            )

            if within_window and event_keys.intersection(incident_keys):
                matching.append(index)

        if not matching:
            incidents.append({
                "_events": [event],
                "_keys": set(event_keys),
                "_first_time": event_time,
            })
            continue

        target_index = matching[0]
        target = incidents[target_index]

        target["_events"].append(event)
        target["_keys"].update(event_keys)

        # Merge other matching incidents only when the combined
        # incident still fits inside the configured time window.
        for index in reversed(matching[1:]):
            other = incidents[index]

            combined_events = target["_events"] + other["_events"]

            times = [
                item["_parsed_timestamp"]
                for item in combined_events
            ]

            span = (max(times) - min(times)).total_seconds()

            if span <= window_seconds:
                target["_events"] = combined_events
                target["_keys"].update(other["_keys"])
                target["_first_time"] = min(times)
                incidents.pop(index)

        target["_events"].sort(
            key=lambda item: item["_parsed_timestamp"]
        )

    results = []

    for incident in incidents:
        incident_events = incident["_events"]

        results.append({
            "correlation_id": (
                "incident-" +
                incident_events[0]["event_id"]
            ),
            "event_count": len(incident_events),
            "event_ids": [
                item["event_id"] for item in incident_events
            ],
            "event_types": [
                item["event_type"] for item in incident_events
            ],
            # Keep event-level relationships for safe downstream actions.
            "events": [{
                "event_id": item["event_id"],
                "event_type": item["event_type"],
                "principal_arn": item["principal_arn"],
                "resource_id": item["resource_id"],
                "source_ip": item["source_ip"],
                "timestamp": item["timestamp"],
            } for item in incident_events],
            "principals": sorted({
                item["principal_arn"]
                for item in incident_events
                if item["principal_arn"]
            }),
            "resources": sorted({
                item["resource_id"]
                for item in incident_events
                if item["resource_id"]
            }),
            "source_ips": sorted({
                item["source_ip"]
                for item in incident_events
                if item["source_ip"]
            }),
            "start_time": incident_events[0]["timestamp"],
            "end_time": incident_events[-1]["timestamp"],
        })

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Multi-signal cloud security event correlator"
    )

    parser.add_argument(
        "--input",
        default="events/sample_events.json"
    )

    parser.add_argument(
        "--allowlist",
        default="config/allowlist.json"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=300
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Enable incident escalation; dry-run is the default"
    )

    args = parser.parse_args()

    try:
        events = load_events(args.input)
        protected = load_allowlist(args.allowlist)

        incidents = correlate_events(
            events,
            window_seconds=args.window
        )

        for incident in incidents:
            incident["protected"] = any(
                principal in protected
                for principal in incident["principals"]
            )

            incident["mode"] = (
                "EXECUTE" if args.execute else "DRY-RUN"
            )

            incident["action"] = (
                "ESCALATION_BLOCKED_PROTECTED_PRINCIPAL"
                if incident["protected"]
                else (
                    "INCIDENT_ESCALATION_ENABLED"
                    if args.execute
                    else "WOULD_ESCALATE"
                )
            )

        print(json.dumps(incidents, indent=2))

        print(
            f"\nProcessed {len(events)} unique events. "
            f"Generated {len(incidents)} incidents."
        )

        if not args.execute:
            print("DRY-RUN: No AWS resources were modified.")

    except (EventValidationError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
