# Reviewer follow-up validation record

Date: 5 December 2026
Cost: $0. No AWS account or paid AWS service was used for this follow-up.

## Automated tests

Command: `python -m pytest -q`

Result: 44 passed. These are fake-client unit tests, separate from the LocalStack run below.

The regression suite includes unique per-run incident audit keys, IAM dry-run state accuracy, exact public RDP/database-port containment, broad sensitive-port range preservation, and redaction of access-key identifiers in evidence state maps. Drift-healer and S3 storage-playbook tests remain fake-client tests.

## Final-code LocalStack run

The final-code validation was run from the user's Mac Terminal against LocalStack Community 4.8.1 on `http://localhost:4567`, account `000000000000`. The guarded bootstrap created the dedicated LocalStack IAM user, VPC, security group, and S3 audit bucket. The end-to-end evidence runner then completed with `PASSED`.

- IAM and network containment each returned `VERIFIED` on two repeated runs. A temporary active LocalStack access key was prepared and contained. The runner tested public SSH on IPv4 and IPv6, RDP/3389, and MySQL/3306.
- Two unique incident audit object keys were created for the repeated incident; both are listed in `audit-key-preservation.json`.
- The S3 storage playbook returned `VERIFIED`; its read-back confirms all four public-access-block controls and default encryption.
- Drift evidence includes a baseline, an out-of-band public PostgreSQL/5432 ingress change, the pre-remediation snapshot, dry-run, verified baseline restoration, and `NO_DRIFT` post-check.
- Sanitized JSON output is retained under `evidence/localstack-validation/20261205T221158Z-7a6e882b/`.
- The two supplied terminal captures are retained in the run's `screenshots/` folder and inserted into the report as Figures 39 and 40. The first shows the earlier readiness failures followed by successful bootstrap; the second shows the final `PASSED` result.

The earlier screenshots remain historical evidence from earlier project states. No live AWS account or paid AWS service was used, and no live AWS validation is claimed.

## Evidence boundary

The repository contains the fake-client test output, this validation record, and sanitized final-code LocalStack JSON artifacts. The original screenshots are retained in the report appendix with their earlier captions and dates. No screenshots or validation output were fabricated.
