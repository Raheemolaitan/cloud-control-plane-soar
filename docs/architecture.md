# Technical Architecture

## Scope

This is a local cloud security automation lab. Boto3 clients are directed to LocalStack by default with dummy credentials. Unit tests exercise mocked clients. Neither the tests nor this repository establish live AWS validation, and the project is not presented as production-ready.

## Components

| Component | Responsibility |
| --- | --- |
| `src/correlator.py` | Input validation, timestamp parsing, duplicate removal, bounded event correlation, event-level incident details |
| `src/orchestrator.py` | Protected-principal handling, action eligibility, action sequencing, incident status aggregation, incident-level audit |
| `src/soar_engine.py` | IAM and security-group containment, before/after snapshots, verification, action-level audit |
| `src/retry.py` | Transient error recognition, exponential backoff, success and exhausted-retry metadata |
| `src/aws_clients.py` | Boto3 client setup for the LocalStack endpoint |
| `config/` | Lab targets and principals excluded from automated containment |
| `events/` | Normalized sample input |
| `tests/` | Unit and regression coverage using fake AWS clients |

## Event flow and correlation

An event is expected to contain an ID, timezone-aware timestamp, supported event type, principal ARN, resource ID, source IP, and object-valued details. Events are deduplicated by ID. Correlation groups events sharing any of the principal, resource, or source-IP identifiers within the configured time window; an incident cannot extend past the window from its earliest event.

Incidents retain each event's type, principal, resource, source IP, timestamp, and ID. Aggregate lists support summaries only. The orchestrator looks up the original event records and checks action eligibility against one event at a time:

- IAM action: event type is an IAM policy change or access-key creation and the event principal equals the configured test-user ARN.
- Network action: event type is a security-group change, the event principal equals the configured test-user ARN, and its resource ID equals the configured security-group ID.

This prevents a shared IP or a different event in the same incident from combining with a configured principal/resource to trigger unrelated containment. Protected principals block the incident before any action.

## IAM containment

For the single configured test user, execution snapshots the user, attached policies, and access keys; ensures a deny-all customer-managed policy exists; attaches it if needed; deactivates active access keys; reads the state back; and records verification. The operation is restricted to the configured lab username and checks the protected-principal list.

This does not prove that all AWS credentials or already-issued sessions are invalidated. Production containment would need reviewed controls for assumed roles, federation, service credentials, sessions, organization policies, and recovery.

## Network containment

The engine inspects the configured security group's ingress. It revokes only public IPv4/IPv6 TCP port 22 permissions whose range is exactly 22–22. This avoids deleting ports 20–21 and 23–25 from a broader permission. A broad TCP range containing port 22 or an all-protocol (`-1`) rule is detected as public SSH exposure, left intact, and returned as `VERIFICATION_FAILED` with `BROAD_PUBLIC_SSH_REQUIRES_MANUAL_REVIEW`. The code does not attempt to replace a broad rule with narrower permissions automatically.

After any safe revocation, the engine reads the group back and checks whether public SSH remains. Verification failure means the exposure remains or the permission cannot be safely narrowed by this implementation.

## Retry and audit behavior

Selected throttling, service, connection, and timeout errors are retried with exponential delays (1, 2, 4, 8 seconds and so on, capped at 60 seconds). Permanent errors are not retried. Retry exhaustion includes operation name, attempt count, delays, error type, and message. Action-level retry records are included in containment results; exceptions escaping an action are also captured in the incident audit as `retry_exhausted` metadata.

Successful, failed, and partially successful execution attempts produce JSON audit records in the configured bucket. An audit write failure is surfaced in the corresponding result. The lab configuration does not establish immutable or independently administered audit storage.

## Modes and operation

Dry-run is the default. It inspects and reports proposed actions without performing cloud mutations or writing execution audits. `--execute` opts into containment and audit writes against the configured LocalStack resources. Setup and command examples are in the repository README.

## Validation and limitations

The automated suite uses fake clients, covering correlation, safety checks, retry logic, containment, verification, and audit output. A passing unit suite demonstrates behavior against these fakes only. It does not demonstrate a live LocalStack run unless separately executed, and it does not validate live AWS. The supplied client factory always sets a LocalStack endpoint and dummy credentials.

Other limitations include narrow event normalization, limited event schema type checks, single configured IAM user and security group, no durable event ingestion, no concurrency/locking strategy, and no production deployment or IAM least-privilege review. S3 versioning, encryption, lifecycle/retention, and restrictive bucket policies need environment-specific configuration for production.
