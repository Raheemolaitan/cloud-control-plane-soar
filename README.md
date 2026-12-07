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
- Captures a versioned, integrity-checked baseline for the configured IAM user, security group, and audit bucket; detects drift; and can restore supported settings with post-change verification and audit.
- Provides a standalone S3 storage playbook for enforcing bucket public-access blocks and default encryption.
- Retries selected transient AWS errors with exponential backoff and stores exhausted retry metadata.
- Detects and contains public ingress on SSH, RDP, and common database/admin ports, with broad ranges left for manual review.
- Gives each incident audit write a per-run key so reprocessing does not overwrite earlier evidence.

## Architecture and event flow

See [docs/architecture.md](docs/architecture.md) for the component map, event flow, containment behavior, audit format, and limitations. See [docs/assignment-work-log.md](docs/assignment-work-log.md) for the assignment history and work completed.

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

Review `config/test_resources.json` and `config/allowlist.json` before running. The bootstrap script provisions dedicated project-named resources in LocalStack, updates the resource configuration, and aligns the bundled security-group event fixture with the generated group ID. It refuses non-loopback endpoints and non-LocalStack account IDs. Read the script before using `--execute`.

Dry-run against the bundled sample events:

```bash
python -m src.orchestrator --input events/sample_events.json
```

Execute against the lab resources only after confirming the configuration:

```bash
python -m src.orchestrator --input events/sample_events.json --execute
```

The `--execute` option mutates the configured LocalStack IAM user and security group and writes audit objects. Each incident audit object key includes a unique run ID. Do not point this prototype at real cloud credentials.

### Drift baseline and healing

Capture a reviewed baseline from the current LocalStack lab state (this writes a local JSON file):

```bash
python -m src.drift_healer --capture-baseline
```

Inspect drift without making changes (default):

```bash
python -m src.drift_healer
```

Apply the targeted restore and verify against the saved baseline:

```bash
python -m src.drift_healer --execute
```

The baseline is bound to the exact configured IAM user, security group, and audit bucket. Review it and keep it protected from untrusted modification. Execute mode reconciles attached IAM policies, restores baseline key statuses and inactivates post-baseline keys, reconciles security-group ingress rules, and restores S3 public-access-block and encryption settings. IAM access keys cannot be deleted or recreated through this workflow: missing baseline keys fail verification, and extra keys must be inactive to be considered contained. Apply only to isolated LocalStack resources. The live LocalStack drift-healer exercise injected security-group ingress drift only. IAM and S3 drift-healer behavior is covered by fake-client unit tests; the S3 storage-guardrail playbook was separately exercised against injected LocalStack bucket-control drift. See `evidence/localstack-validation/20261207T082538Z-61666a0d/`. No live AWS validation is claimed.

### S3 storage guardrails

Check the configured audit bucket without changing it:

```bash
python -m src.storage_playbook
```

Apply all four public-access-block settings and configured default encryption, then verify and audit:

```bash
python -m src.storage_playbook --execute
```

Desired settings are in `config/s3_security_baseline.json`. The command only targets the bucket configured as `audit_bucket` and should be run only against the isolated LocalStack lab. Unit tests cover dry-run, successful application/read-back, and failed verification. In run `20261207T082538Z-61666a0d`, the runner removed the test bucket's public-access-block configuration and default encryption, captured a dry-run proposing both restorations, executed them with `VERIFIED`, and confirmed a compliant `NO_DRIFT` post-check. The four supplied terminal captures of the saved artifacts appear as Figures 41–44 in the report and are stored under `evidence/localstack-validation/20261207T082538Z-61666a0d/screenshots/`.

### Reviewer follow-up LocalStack validation

The guarded end-to-end evidence runner targets only the project’s LocalStack endpoint on loopback port `4567`. It refuses non-loopback endpoints, non-LocalStack account IDs, unexpected resource names, and pre-existing broad public sensitive-port rules. It injects temporary SSH/RDP/database exposure rules, runs containment twice to demonstrate unique incident audit keys, weakens the S3 controls on the test bucket and proves remediation, captures a temporary drift baseline, injects a narrow PostgreSQL rule, heals it, and checks for no remaining drift. IAM and S3 drift-healer reconciliation itself remains unit-tested only; the S3 storage playbook's targeted controls were exercised live in LocalStack. The raw baselines and access-key identifiers are not included in saved evidence; JSON evidence is written under `evidence/localstack-validation/<run-id>/`.

If the dedicated test resources are not present in that LocalStack instance, provision the named IAM user, private test VPC, security group, audit bucket, and local config first:

```bash
LOCALSTACK_ENDPOINT=http://localhost:4567 AWS_DEFAULT_REGION=us-east-1 \
  python scripts/bootstrap_localstack_resources.py --execute
```

The bootstrap command has the same loopback endpoint and LocalStack account checks as the evidence runner. It creates only project-named resources inside LocalStack; it does not create internet gateways, subnets, or live AWS resources.

After confirming Docker shows the `guardduty-remediation-localstack` container healthy and its host mapping uses port `4567`, run:

```bash
LOCALSTACK_ENDPOINT=http://localhost:4567 AWS_DEFAULT_REGION=us-east-1 \
  python scripts/run_localstack_validation.py --execute
```

`--execute` is required because this lab run changes only the specifically guarded LocalStack test user, security group, and audit bucket. The 7 December 2026 run on LocalStack Community 4.8.1 passed; sanitized results are in `evidence/localstack-validation/20261207T082538Z-61666a0d/`. The complete fake-client unit suite passes **44 tests** (`python -m pytest -q`). Unit tests use fakes and do not establish live AWS behavior. No live AWS validation is claimed.

Run the full automated test suite:

```bash
python -m pytest
```

Unit tests use fakes and do not establish LocalStack or live AWS validation. No live AWS validation is claimed.

## Repository layout

```text
config/       Lab target resources and protected-principal list
docs/         Architecture and assignment work log
events/       Normalized example events
scripts/      Local lab resource setup helper
src/          Correlator, orchestrator, clients, containment, retries
tests/        Unit and regression tests
```

## Safety and limitations

- Correlation uses shared identifiers for grouping, but a shared source IP cannot transfer action eligibility across principals or resources.
- Exact public rules for SSH (22), RDP (3389), and common data/admin ports (1433, 1521, 3306, 5432, 5439, 6379, 9042, 9200, 27017) can be revoked while preserving private CIDRs. Broad ranges and protocol `-1` rules are left unchanged and reported for manual review because revoking them would remove unrelated access.
- IAM deny policy attachment and key deactivation do not invalidate every session, role, federation, or alternate credential path.
- Audit storage is a lab S3-compatible bucket. Production retention, versioning, encryption, access restrictions, and independent audit controls are not configured here.
- There is no comprehensive production-grade event schema, durable queue, concurrency control, or multi-account deployment model. Incident IDs are preserved, but each execution writes a new immutable-by-key object; bucket versioning/Object Lock is not configured.
- LocalStack behavior does not prove equivalence to live AWS behavior. Validate permissions, API semantics, failure modes, and containment policy independently before any real deployment.
