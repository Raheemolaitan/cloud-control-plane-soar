# Reviewer follow-up validation record

Date: 7 December 2026
Cost: $0. No AWS account or paid AWS service was used for this follow-up.

## Automated tests

Command: `python -m pytest -q`

Result: 44 passed. These are fake-client unit tests, separate from the LocalStack run below.

The regression suite includes unique per-run incident audit keys, IAM dry-run state accuracy, exact public RDP/database-port containment, broad sensitive-port range preservation, and redaction of access-key identifiers in evidence state maps. Drift-healer and S3 storage-playbook tests remain fake-client tests.

## Final-code LocalStack run

The final-code validation was run against LocalStack Community 4.8.1 on `http://localhost:4567`, account `000000000000`. The guarded bootstrap had already created the dedicated LocalStack IAM user, VPC, security group, and S3 audit bucket. On 7 December 2026, evidence run `20261207T082538Z-61666a0d` completed with `PASSED`.

- IAM and network containment each returned `VERIFIED` on two repeated runs. A temporary active LocalStack access key was prepared and contained. The runner tested public SSH on IPv4 and IPv6, RDP/3389, and MySQL/3306.
- Two unique incident audit object keys were created for the repeated incident; both are listed in `audit-key-preservation.json`.
- To exercise a real remediation path, the runner removed the isolated bucket's public-access-block configuration and default encryption. Dry-run proposed both fixes; execute returned `VERIFIED`; read-back confirmed all four public-access-block controls and AES256 default encryption; a final dry-run returned `NO_DRIFT`.
- Drift evidence includes a baseline, an out-of-band public PostgreSQL/5432 ingress change, the pre-remediation snapshot, dry-run, verified baseline restoration, and `NO_DRIFT` post-check.
- Sanitized JSON output for the new run is retained under `evidence/localstack-validation/20261207T082538Z-61666a0d/`. Earlier run artifacts remain under `evidence/localstack-validation/20261205T221158Z-7a6e882b/`.
- Figures 1–38 in the report remain labeled as historical screenshots from earlier project states. Figures 39–40 show the 5 December LocalStack terminal session.
- The four supplied terminal screenshots for the 7 December S3 scenario are retained under `evidence/localstack-validation/20261207T082538Z-61666a0d/screenshots/` and placed in the report as Figures 41–44. They display saved baseline/weakening, dry-run, execute, and post-check artifacts.

Only security-group ingress drift was injected in the live LocalStack drift-healer scenario. IAM and S3 drift-healer reconciliation is covered by fake-client tests only; the separate S3 storage playbook was exercised live in LocalStack. No live AWS account or paid AWS service was used, and no live AWS validation is claimed.

## Evidence boundary

The repository contains the fake-client test output, this validation record, and sanitized final-code LocalStack JSON artifacts. The raw baseline for the 5 December run was deleted for sanitization, so its recorded SHA-256 (`3b12d550…`) can no longer be independently re-checked; the 7 December baseline was also temporary and deleted after the run. The original screenshots are retained in the report appendix with their earlier captions and dates. No screenshots or validation output were fabricated.
