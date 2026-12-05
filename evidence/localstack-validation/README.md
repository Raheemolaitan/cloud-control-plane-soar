# Final-code LocalStack validation evidence

Successful run: `20261205T221158Z-7a6e882b`
LocalStack Community: 4.8.1 at `http://localhost:4567`
Account: `000000000000`
Result: `PASSED`

The dedicated LocalStack user, VPC, security group, and S3 audit bucket were provisioned by the guarded bootstrap script. No live AWS account or paid service was used.

The run artifacts are sanitized JSON. Access-key identifiers and secrets are redacted, and the raw drift baseline was temporary and removed after validation. `summary.json` records its baseline ID and digest.

The two supplied terminal screenshots are also included in `screenshots/` and reproduced as Figures 39 and 40 in the report's validation section. Figure 39 records the initial service-readiness failures followed by successful resource bootstrap; Figure 40 shows the completed `PASSED` validation summary.

| Evidence file | What it records |
|---|---|
| `bootstrap.json` | Successful guarded creation of the LocalStack test IAM user, VPC, security group, and audit bucket |
| `preflight.json` | LocalStack version, account, configured targets, and starting exposures |
| `events.json` | Synthetic IAM, key-creation, and security-group events used for the run |
| `containment-run-1.json` / `containment-run-2.json` | IAM and network verification on repeated processing, including SSH IPv4/IPv6, RDP/3389, and MySQL/3306 |
| `audit-key-preservation.json` | Two distinct incident audit keys created across repeated runs |
| `storage-dry-run.json` / `storage-execute.json` | S3 proposed changes and verified read-back |
| `summary.json` | Overall result, baseline identity/digest, and phase statuses |
| `drift-pre-remediation-snapshot.json` | State after the out-of-band PostgreSQL/5432 rule was added |
| `drift-dry-run.json` | Detected drift and proposed baseline restoration |
| `drift-remediation.json` | Execute-mode restore and `VERIFIED` result |
| `drift-post-check.json` | Final `NO_DRIFT` result |

These artifacts demonstrate LocalStack lab behavior only; they do not establish live AWS behavior.
