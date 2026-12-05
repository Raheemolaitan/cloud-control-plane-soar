#!/usr/bin/env python3

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone

from src.aws_clients import get_iam_client, get_s3_client
from src.correlator import (
    load_events,
    load_allowlist,
    correlate_events,
)
from src.soar_engine import (
    load_config,
    contain_iam_user,
    contain_security_group,
)
from src.retry import RetryExhaustedError

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent

IAM_EVENT_TYPES = {
    "IAM_POLICY_CHANGE",
    "ACCESS_KEY_CREATED",
}

NETWORK_EVENT_TYPES = {
    "SECURITY_GROUP_CHANGE",
}


def save_incident_audit(bucket, incident):
    timestamp = incident["timestamp"]
    key = (
        f"incidents/{timestamp[:10]}/"
        f"{incident['correlation_id']}-{incident['run_id']}.json"
    )

    get_s3_client().put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(incident, indent=2, default=str),
        ContentType="application/json",
    )

    return key


def process_incidents(input_file, window=300, execute=False):
    resources, protected = load_config()

    events = load_events(input_file)
    events_by_id = {event["event_id"]: event for event in events}
    incidents = correlate_events(
        events,
        window_seconds=window,
    )

    iam = get_iam_client()

    configured_user = resources["iam_user"]
    configured_arn = iam.get_user(
        UserName=configured_user
    )["User"]["Arn"]

    configured_sg = resources["security_group_id"]

    results = []
    run_id = uuid.uuid4().hex

    for incident in incidents:
        incident_events = [
            events_by_id[event_id]
            for event_id in incident["event_ids"]
            if event_id in events_by_id
        ]
        incident_events = [
            event for event in incident_events
            if all(key in event for key in ("event_type", "principal_arn", "resource_id"))
        ]
        if not incident_events:
            incident_events = incident.get("events", [])
        principals = set(incident["principals"])

        result = {
            **incident,
            "mode": "EXECUTE" if execute else "DRY_RUN",
            "run_id": run_id,
            "containment": {},
            "status": "NO_ACTION",
        }

        # Fail closed if any protected principal is involved.
        if principals.intersection(protected):
            result["status"] = "BLOCKED_PROTECTED_PRINCIPAL"
            result["timestamp"] = datetime.now(
                timezone.utc
            ).isoformat()

            if execute:
                try:
                    result["audit_object"] = save_incident_audit(
                        resources["audit_bucket"],
                        result,
                    )
                except Exception as exc:
                    result["audit_error"] = str(exc)
                    result["status"] = "AUDIT_FAILED"

            results.append(result)
            continue

        # IAM containment: exact configured principal only.
        iam_signal = any(
            event["principal_arn"] == configured_arn
            and event["event_type"] in IAM_EVENT_TYPES
            for event in incident_events
        )
        if iam_signal:
            try:
                result["containment"]["iam"] = contain_iam_user(
                    configured_user,
                    execute=execute,
                )
            except Exception as exc:
                result["containment"]["iam"] = {
                    "status": "ERROR",
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                }
                if isinstance(exc, RetryExhaustedError):
                    result["containment"]["iam"]["retry_exhausted"] = {
                        "operation": exc.operation,
                        "attempts": exc.attempts,
                        "delays_seconds": exc.delays,
                    }

        # Network containment: exact configured security group only.
        network_signal = any(
            event["principal_arn"] == configured_arn
            and event["resource_id"] == configured_sg
            and event["event_type"] in NETWORK_EVENT_TYPES
            for event in incident_events
        )
        if network_signal:
            try:
                result["containment"]["network"] = (
                    contain_security_group(execute=execute)
                )
            except Exception as exc:
                result["containment"]["network"] = {
                    "status": "ERROR",
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                }
                if isinstance(exc, RetryExhaustedError):
                    result["containment"]["network"]["retry_exhausted"] = {
                        "operation": exc.operation,
                        "attempts": exc.attempts,
                        "delays_seconds": exc.delays,
                    }

        # Aggregate outcomes without discarding individual results.
        if result["containment"]:
            statuses = [
                item["status"]
                for item in result["containment"].values()
            ]

            verified_count = statuses.count("VERIFIED")
            failed_count = sum(
                status not in {"VERIFIED", "DRY_RUN"}
                for status in statuses
            )

            if not execute:
                result["status"] = (
                    "CONTAINMENT_FAILED"
                    if failed_count
                    else "DRY_RUN"
                )

            elif all(status == "VERIFIED" for status in statuses):
                result["status"] = "VERIFIED"

            elif verified_count > 0:
                result["status"] = "PARTIAL_CONTAINMENT"

            else:
                result["status"] = "CONTAINMENT_FAILED"

        result["timestamp"] = datetime.now(
            timezone.utc
        ).isoformat()

        # Persist the complete correlated incident in execute mode.
        if execute:
            try:
                result["audit_object"] = save_incident_audit(
                    resources["audit_bucket"],
                    result,
                )
            except Exception as exc:
                result["audit_error"] = str(exc)
                result["status"] = "AUDIT_FAILED"

        results.append(result)

    return {
        "mode": "EXECUTE" if execute else "DRY_RUN",
        "window_seconds": window,
        "events_processed": len(events),
        "incidents_generated": len(incidents),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Multi-signal cloud SOAR orchestrator"
    )

    parser.add_argument(
        "--input",
        default="events/sample_events.json",
    )

    parser.add_argument(
        "--window",
        type=int,
        default=300,
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute containment. Default is dry-run.",
    )

    args = parser.parse_args()

    try:
        result = process_incidents(
            args.input,
            window=args.window,
            execute=args.execute,
        )

        print(json.dumps(result, indent=2, default=str))

        if args.execute and any(
            item["status"] not in {"VERIFIED", "NO_ACTION",
                                   "BLOCKED_PROTECTED_PRINCIPAL"}
            for item in result["results"]
        ):
            sys.exit(1)

    except Exception as exc:
        print(f"SOAR ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
