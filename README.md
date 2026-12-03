# Cloud Control Plane SOAR

A Python lab prototype that correlates cloud security events, evaluates them against configured test resources, and can orchestrate IAM and security-group containment. It uses Boto3 and is configured for LocalStack. **The project has not been validated against live AWS and is not a production incident-response service.**

## What it does

- Validates and deduplicates normalized security events.
- Groups events that share a principal, resource, or source IP inside a time window.
- Triggers IAM containment only from an event belonging to the configured IAM principal.
- Triggers network containment only from a security-group event that belongs to the configured principal and exact configured group.
- Supports dry-run by default and requires `--execute` to change lab resources.
- Verifies changes by reading IAM or security-group state back.
- Writes execution records to the configured S3-compatible audit bucket.
- Retries selected transient AWS errors with exponential backoff and stores exhausted retry metadata.

## Architecture and event flow

See [docs/architecture.md](docs/architecture.md) for the component map, event flow, containment behavior, audit format, and limitations.

1. `src/correlator.py` loads normalized events, validates fields and timestamps, removes duplicate IDs, then correlates events inside the configured window.
2. Each incident retains its event-level principal, resource, type, and source IP relationships. The orchestrator uses event records, not aggregate incident fields, for action eligibility.
3. `src/orchestrator.py` checks protected principals and exact configured targets. It runs the relevant action(s) and aggregates results while retaining individual failures.
4. `src/soar_engine.py` performs the lab containment operations and read-back verification. It records before/after state and retries.
5. Audit records are written to S3/LocalStack in execute mode. The incident record includes per-action errors and retry exhaustion details.

## Requirements

- Python 3.10 or newer
- LocalStack with IAM, EC2, S3, and STS services available
- Docker, if using the supplied LocalStack environment

The client configuration defaults to `http://localhost:4567` with dummy credentials. Set `LOCALSTACK_ENDPOINT` and `AWS_DEFAULT_REGION` to match your lab. It does not provide a supported live-AWS configuration path.

## Setup and run

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Review `config/test_resources.json` and `config/allowlist.json` before running. The example IDs and names must match resources created in your own LocalStack environment. `scripts/create_test_resources.py` provisions the dedicated lab resources and updates the resource file; inspect the script and target LocalStack endpoint first.

Dry-run against the bundled sample events:

```bash
python -m src.orchestrator --input events/sample_events.json
```

Execute against the lab resources only after confirming the configuration:

```bash
python -m src.orchestrator --input events/sample_events.json --execute
```

The `--execute` option mutates the configured LocalStack IAM user and security group and writes audit objects. Do not point this prototype at real cloud credentials.

Run the full automated test suite:

```bash
python -m pytest
```

Unit tests use fakes and do not establish LocalStack or live AWS validation. No live AWS validation is claimed.

## Repository layout

```text
config/       Lab target resources and protected-principal list
docs/         Architecture and technical behavior
 events/      Normalized example events
 scripts/     Local lab resource setup helper
 src/         Correlator, orchestrator, clients, containment, retries
 tests/       Unit and regression tests
```

## Safety and limitations

- Correlation uses shared identifiers for grouping, but a shared source IP cannot transfer action eligibility across principals or resources.
- Exact public TCP/22 rules can be revoked while preserving other CIDRs. A broad TCP port range containing 22, or protocol `-1`, is left unchanged and reported as requiring manual review because revoking the permission would also remove non-SSH access.
- IAM deny policy attachment and key deactivation do not invalidate every session, role, federation, or alternate credential path.
- Audit storage is a lab S3-compatible bucket. Production retention, versioning, encryption, access restrictions, and independent audit controls are not configured here.
- There is no comprehensive production-grade event schema, durable queue, concurrency control, or multi-account deployment model.
- LocalStack behavior does not prove equivalence to live AWS behavior. Validate permissions, API semantics, failure modes, and containment policy independently before any real deployment.


## Assignment work log

See [docs/assignment-work-log.md](docs/assignment-work-log.md) for the complete chronological record of the assignment.
