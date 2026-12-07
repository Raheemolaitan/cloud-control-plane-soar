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
| `src/drift_healer.py` | Versioned baseline capture, integrity/target checks, drift comparison, optional targeted restore, post-change verification, and audit |
| `src/storage_playbook.py` | S3 public-access block and default-encryption enforcement, verification, and audit |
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

The engine inspects the configured security group's ingress. It identifies public IPv4/IPv6 ingress on SSH (22), RDP (3389), and common database/admin ports (1433, 1521, 3306, 5432, 5439, 6379, 9042, 9200, 27017). It revokes a matching CIDR only when the permission is an exact TCP-port rule. Broad TCP ranges and all-protocol (`-1`) rules are detected, left intact, and reported for manual review; the code does not replace them with narrower permissions automatically. Other ports remain outside the configured sensitive-port set.

After any safe revocation, the engine reads the group back and checks whether any configured sensitive-port exposure remains. Verification failure means exposure remains or a broad permission cannot be safely narrowed by this implementation.

## Retry and audit behavior

Selected throttling, service, connection, and timeout errors are retried with exponential delays (1, 2, 4, 8 seconds and so on, capped at 60 seconds). Permanent errors are not retried. Retry exhaustion includes operation name, attempt count, delays, error type, and message. Action-level retry records are included in containment results; exceptions escaping an action are also captured in the incident audit as `retry_exhausted` metadata.

Successful, failed, and partially successful execution attempts produce JSON audit records in the configured bucket. Incident audit object keys include a per-run UUID in addition to the deterministic incident ID, so a re-run creates a distinct object instead of replacing prior incident evidence. An audit write failure is surfaced in the corresponding result. The lab configuration does not establish immutable or independently administered audit storage.

## Modes and operation

Dry-run is the default. It inspects and reports proposed actions without performing cloud mutations or writing execution audits. `--execute` opts into containment and audit writes against the configured LocalStack resources. Setup and command examples are in the repository README.

## Validation and limitations

The automated suite uses fake clients, covering correlation, safety checks, retry logic, containment, verification, and audit output. A passing unit suite demonstrates behavior against these fakes only. It does not demonstrate a live LocalStack run unless separately executed, and it does not validate live AWS. The supplied client factory always sets a LocalStack endpoint and dummy credentials.

Other limitations include narrow event normalization, limited event schema type checks, single configured IAM user and security group, no durable event ingestion, no concurrency/locking strategy, and no production deployment or IAM least-privilege review. S3 versioning, encryption, lifecycle/retention, and restrictive bucket policies need environment-specific configuration for production.


## Drift baseline and self-healing

`src/drift_healer.py` captures a versioned JSON baseline for the exact configured IAM user, security group, and audit bucket. It records attached policy ARNs, access-key status, normalized ingress permissions, S3 public-access-block settings, and S3 encryption configuration. A SHA-256 digest detects accidental or unauthorized edits to the baseline; the baseline targets must exactly match current project configuration before a comparison or mutation proceeds.

Run `python -m src.drift_healer --capture-baseline` only after reviewing the current lab state. The default `python -m src.drift_healer` compares current state and reports proposed changes without mutating resources or writing an execution audit. `--execute` applies only the differences from the baseline, reads state back, records remaining drift, and writes a drift audit object. The reconciler does not delete IAM access keys because that action is irreversible: it reactivates/deactivates baseline keys to their recorded status, marks post-baseline keys inactive, and fails verification when a baseline key is missing. Additional inactive keys are treated as contained.

Baseline integrity is not cryptographic authenticity: the digest is stored beside the file and does not prevent a capable writer from changing both. Protect baseline files with filesystem access controls and reviewed backups. Operations remain scoped to configured LocalStack resources. Fake-client tests cover capture/integrity and target binding, no-drift, dry-run non-mutation, IAM/network/S3 restoration, irreversible missing-key failure, and audit failure. The live LocalStack drift-healer exercise injected security-group ingress drift only; IAM and S3 drift-healer restoration remain covered by fake-client tests only. The separate S3 storage-guardrail playbook was exercised against removed public-access-block and encryption controls in run `20261207T082538Z-61666a0d`, where dry-run proposed both fixes, execute returned `VERIFIED`, and the post-check returned `NO_DRIFT`. No live AWS drift-healing run has been performed.


## S3 storage guardrails

`src/storage_playbook.py` is a separate targeted playbook for the configured audit bucket. Its reviewed policy is stored in `config/s3_security_baseline.json`: all four S3 Block Public Access controls enabled and default server-side encryption set to AES256. The default command is read-only dry-run; `--execute` writes the controls, reads them back, reports verification and persists an audit record. API failures and read-back mismatches are surfaced. The playbook does not configure bucket policy, ACLs on individual objects, access logging, versioning, Object Lock, retention, or KMS key policy. Fake-client tests cover proposals, application, verification failure, and already-compliant state. Final-code LocalStack execution returned `VERIFIED`; no live AWS validation is claimed.


## Reviewer follow-up and integration status

The fake-client suite contains 44 tests covering dry-run state-aware IAM actions, unique incident audit keys across repeated runs, public RDP/database-port rules, drift-healer IAM/network/S3 behavior, and the storage playbook. Final-code LocalStack Community 4.8.1 runs passed on 5 and 7 December 2026. The drift-healer integration scenario injected security-group ingress drift only; IAM and S3 drift-healer reconciliation were not injected live. The separate S3 storage playbook was exercised against removed public-access-block and default-encryption controls in run `evidence/localstack-validation/20261207T082538Z-61666a0d/`: dry-run proposed both fixes, execute verified them, and post-check returned `NO_DRIFT`. The earlier screenshots remain historical evidence for the earlier code state. No live AWS validation is claimed.
