# Final-code LocalStack validation evidence

Latest successful run: `20261207T082538Z-61666a0d`
LocalStack Community: 4.8.1 at `http://localhost:4567`
Account: `000000000000`
Result: `PASSED`

The dedicated LocalStack user, VPC, security group, and S3 audit bucket were provisioned by the guarded bootstrap script. No live AWS account or paid service was used. Earlier final-code run evidence remains in `20261205T221158Z-7a6e882b/`.

The run artifacts are sanitized JSON. Access-key identifiers and secrets are redacted, and raw drift baselines were temporary and removed after validation. `summary.json` records each baseline ID and digest. The 5 December raw drift baseline was deleted for sanitization; its recorded SHA-256 (`3b12d550…`) can no longer be independently re-checked. The 7 December baseline was also temporary, so its digest is not independently re-checkable.

The two supplied terminal screenshots are retained under `20261205T221158Z-7a6e882b/screenshots/` and reproduced as Figures 39 and 40 in the report's validation section. Figure 39 records the initial service-readiness failures followed by successful resource bootstrap; Figure 40 shows the completed 5 December `PASSED` validation summary. They do not depict the 7 December S3-control drift run.

The four user-provided terminal captures for the 7 December S3 control-remediation artifacts are retained under `20261207T082538Z-61666a0d/screenshots/` and included as Figures 41–44. They show the saved baseline and weakening record, dry-run, execute result, and verification/post-check. These are terminal views of sanitized saved evidence for the run, not a new remediation run.

| Evidence file | What it records |
|---|---|
| `20261205T221158Z-7a6e882b/bootstrap.json` | Successful guarded creation of the LocalStack test IAM user, VPC, security group, and audit bucket |
| `20261207T082538Z-61666a0d/preflight.json` | LocalStack version, account, configured targets, and starting exposures for the latest run |
| `20261207T082538Z-61666a0d/events.json` | Synthetic IAM, key-creation, and security-group events used for the latest run |
| `20261207T082538Z-61666a0d/containment-run-1.json` / `containment-run-2.json` | IAM and network verification on repeated processing, including SSH IPv4/IPv6, RDP/3389, and MySQL/3306 |
| `20261207T082538Z-61666a0d/audit-key-preservation.json` | Two distinct incident audit keys created across repeated runs |
| `20261207T082538Z-61666a0d/storage-baseline.json` | Compliant initial state of the isolated audit bucket |
| `20261207T082538Z-61666a0d/storage-drift-injection.json` | Out-of-band removal of public-access block and default encryption in LocalStack |
| `20261207T082538Z-61666a0d/storage-dry-run.json` / `storage-execute.json` | Dry-run proposes both controls; execute restores them and reads back `VERIFIED` |
| `20261207T082538Z-61666a0d/storage-post-check.json` | Compliant bucket returns `NO_DRIFT` after remediation |
| `20261207T082538Z-61666a0d/summary.json` | Overall result, baseline identity/digest, and phase statuses |
| `20261207T082538Z-61666a0d/drift-pre-remediation-snapshot.json` | State after the out-of-band PostgreSQL/5432 rule was added |
| `20261207T082538Z-61666a0d/drift-dry-run.json` | Detected security-group ingress drift and proposed baseline restoration |
| `20261207T082538Z-61666a0d/drift-remediation.json` | Execute-mode restore and `VERIFIED` result |
| `20261207T082538Z-61666a0d/drift-post-check.json` | Final `NO_DRIFT` result |

In the drift-healer scenario, only security-group ingress drift was injected during the LocalStack run. IAM and S3 drift-healer reconciliation is covered by fake-client tests only. The separate S3 storage-guardrail playbook was exercised against injected bucket-control drift in the 7 December LocalStack run. These artifacts demonstrate LocalStack lab behavior only; they do not establish live AWS behavior.
