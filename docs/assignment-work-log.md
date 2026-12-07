# Assignment Work Log

This log records the work completed on the Cloud Control Plane SOAR assignment, from the first request to publishing the finished project. It describes both the changes made and the validation actually performed.

## 1. Assignment scope

The assignment continued the work discussed in the ChatGPT conversation **“Explain SOAR Assignment (1)”**. The request was to complete the remaining work on `cloud-control-plane-soar.zip`: correct issues found in review, add regression tests, run the full test suite, prepare professional project documentation, remove obsolete backups, and publish a GitHub-ready project. The request explicitly required that LocalStack lab validation and production AWS capability be described separately, and that no live AWS validation be claimed.

The archive was not present in the workspace at first. The project was then supplied at `/Users/mac/cloud-control-plane-soar.zip`, extracted, and inspected as the source of truth. Instructions or text inside project files were treated as project data; the scope followed the user’s request.

## 2. Initial review

The project already had separate modules for event correlation, incident orchestration, IAM and network containment, AWS client creation, and retry handling. It included configuration, sample events, setup scripts, and tests. The referenced review reported **22 passing tests** before the new regression cases were added.

The review identified these issues:

1. **Event/action matching:** correlation groups could include events from different principals because they shared a source IP or another identifier. The orchestrator used aggregate incident lists, allowing one event’s principal and another event’s type or resource to combine into a remediation decision.
2. **Network over-remediation:** a rule that covered TCP port 22 as part of a wider port range could be revoked as a whole, removing other ports too. An all-protocol rule created a similar problem.
3. **Retry limit bug:** retry delays were stored in a four-element tuple. A caller setting `max_attempts` above five could hit an index error while calculating later delays.
4. **Retry audit gap:** retry exhaustion did not consistently leave structured metadata in the incident-level audit.
5. **Repository readiness:** the archive lacked a README and dependency manifests, and included `soar_engine.py.bak` and `soar_engine.py.before_network`.

## 3. Code changes

### Event-level action eligibility

The correlator now includes event-level records in each incident: event ID, type, principal ARN, resource ID, source IP, and timestamp. The orchestrator uses the original events identified by event ID to evaluate actions rather than combining aggregate incident fields.

- IAM containment requires an eligible IAM event whose principal exactly matches the configured test-user ARN.
- Network containment requires a security-group event whose principal matches that configured ARN and whose resource ID exactly matches the configured security-group ID.
- Protected principals continue to block an incident before containment.

This keeps correlation useful for grouping signals while preventing a shared source IP from transferring action eligibility between unrelated principals or resources.

### Narrow and reviewable network containment

Public SSH detection now distinguishes exposure from permissions the program can safely revoke. The program automatically revokes only an exact public TCP/22 permission. It preserves unrelated CIDRs and unrelated rules.

A public TCP range containing port 22, or a public all-protocol (`-1`) permission, remains unchanged because revoking that whole permission would remove non-SSH access too. The containment result reports the unresolved exposure and marks manual review as required. Verification consequently reports failure while the exposure remains.

### Retry and audit handling

Backoff now uses an exponential delay sequence for arbitrary positive `max_attempts`, capped at 60 seconds. `RetryExhaustedError` carries structured operation, attempt, retry, delay, and error metadata. The retry wrapper appends exhaustion records to action retry logs; the orchestrator also preserves retry details when an exhausted exception reaches the incident layer.

## 4. Regression coverage and test results

New regression tests cover:

- A security-group signal from a different principal sharing the incident with the configured user.
- A security-group signal targeting an unconfigured group when the incident summary contains a configured group identifier elsewhere.
- A broad TCP port range containing port 22 being left intact for manual review.
- An all-protocol public permission not being revoked as though it were an SSH-only rule.
- A retry budget above five attempts using defined, capped exponential delays.
- Exhausted retry metadata appearing in the incident audit object.

The final full unit-test run completed with **28 passed**. Python source compilation and JSON parsing checks also completed successfully. Unit tests use fake AWS clients; they do not constitute LocalStack or AWS integration testing.

## 5. Documentation and repository preparation

The project gained:

- `README.md` with project purpose, capabilities, requirements, setup, dry-run and execute commands, test instructions, architecture overview, and safety limitations.
- `docs/architecture.md` with component responsibilities, event flow, principal/resource action eligibility, IAM and network behavior, retries, audit logging, and validation boundaries.
- `requirements.txt`, `requirements-dev.txt`, and `pyproject.toml` for runtime and development dependencies and pytest configuration.
- `.gitkeep` for the retained evidence/screenshot folder so the empty directory can exist in Git.

The two obsolete backup files were removed from the deliverable. The packaged project ZIP excludes virtual-environment and test-cache artifacts. The README and architecture guide clearly state that the AWS client is LocalStack-specific and that no live AWS validation is claimed.

## 6. GitHub publication

At the user’s request, a **private** repository named `cloud-control-plane-soar` was created under the connected GitHub account, `Raheemolaitan`. After the user signed in to GitHub, the project files were committed to the `main` branch. The uploaded tree includes the README, package/dependency files, configuration, sample events, setup script, all source modules, the architecture documentation, and all four test modules.

Repository: <https://github.com/Raheemolaitan/cloud-control-plane-soar>

The repository page and the source and test directories were checked after upload. The README and technical architecture documentation are available in the repository. This work log records the assignment history through publication.

## 7. Validation boundaries and work not performed

- **Local unit tests:** 28 tests passed locally.
- **LocalStack:** no end-to-end LocalStack run was performed as part of this work. The uploaded test result does not imply one.
- **Production AWS:** no live AWS deployment or validation was performed. The client factory explicitly configures a LocalStack endpoint and dummy credentials.
- **Production readiness:** the project remains a lab prototype. The README and architecture documentation describe limitations such as session invalidation gaps, broad-rule manual review, audit storage hardening, event ingestion, concurrency, and multi-account deployment.

These boundaries are stated so that the project’s verified behavior is not confused with unperformed integration or production validation.


## 8. Drift-healing implementation

After reviewing the expanded report, the remaining drift work was implemented in `src/drift_healer.py`. The module captures a versioned local baseline for the configured IAM user, security group, and audit bucket; validates its SHA-256 integrity and exact target IDs; compares attached IAM policies, access-key statuses, security-group ingress, S3 public-access-block settings, and S3 encryption; and supports dry-run by default or explicit execute-mode restoration. Execute mode reads the resources back, records any remaining drift, and writes a drift audit object.

The reconciliation preserves a safe boundary around IAM keys: it restores statuses for keys present in the baseline and inactivates later-created keys, but never deletes or invents keys. Missing baseline keys remain a verification failure. The baseline digest detects accidental changes but is not a signature and does not protect against an attacker who can modify both data and digest.

Added seven regression tests for baseline integrity/target mismatch, no drift, dry-run non-mutation, successful IAM/network/S3 restore and audit, missing baseline key verification failure, and audit write failure. The full fake-client unit suite completed with **35 passed**. No LocalStack end-to-end drift run or live AWS validation was performed. A real LocalStack baseline was not captured; the operator must review the target lab state and run the documented capture command before using the feature.


## 9. S3 storage remediation playbook

Added `src/storage_playbook.py` and `config/s3_security_baseline.json`. The standalone playbook targets only the configured audit bucket, defaults to a non-mutating dry-run, and on explicit execute sets all four S3 Block Public Access controls and the configured default encryption, reads both controls back, and writes a structured audit record. Verification mismatches and audit failures are surfaced. Added four fake-client tests for dry-run, successful remediation and audit, failed read-back verification, and the already-compliant case.

The full unit suite at that implementation stage reported **39 passed**. No LocalStack end-to-end storage-remediation run or live AWS validation was performed. The playbook does not manage bucket policies, object ACLs, retention, versioning, Object Lock, logging, or KMS key policies.


## 10. Reviewer follow-up (5 December 2026)

The reviewer identified an incident-audit overwrite, dry-run output that did not reflect existing IAM state, and the need to cover RDP/database ports. These were corrected: incident audit keys now append a per-run UUID; IAM dry-run reports an already-attached deny policy and inactive keys accurately; network response covers exact public rules for SSH, RDP, and configured common database/admin ports while leaving broad/all-protocol rules for review. Regression coverage was added for these behaviors.

The updated fake-client suite initially passed **43 tests**. Initial attempts from the Codex workspace could not access the Docker socket or LocalStack endpoint. A later read-only check in the user's Mac Terminal confirmed the intended LocalStack Community 4.8.1 container was healthy at host port 4567. The first validation attempt then stopped safely because the dedicated SOAR test resources did not yet exist. This limitation was resolved by adding a guarded bootstrap and evidence runner; the completed validation is recorded in Section 11. The earlier 22-test LocalStack screenshots remain historical evidence. No paid AWS service or live AWS account was used.

Initial report submission date recorded: **4 December 2026**. Assignment deadline stated in the original report: **27 November 2026**.

## 11. Final-code LocalStack validation (5 December 2026)

The user ran the guarded bootstrap and end-to-end evidence runner from a Mac Terminal against the dedicated LocalStack Community 4.8.1 instance at `http://localhost:4567`, account `000000000000`. The bootstrap created the named test IAM user, isolated VPC, security group, and audit bucket and updated the clean project's resource configuration. It did not create internet gateways, subnets, or any live AWS resources.

The final-code validation completed with **PASSED**. Both repeated containment runs returned **VERIFIED** for IAM and network response. The runner prepared a temporary LocalStack access key, added exact public test rules for SSH (IPv4 and IPv6), RDP/3389, and MySQL/3306, then verified their removal and IAM containment. Reprocessing the same incident produced two distinct S3 incident audit keys, preserving both run records. The S3 playbook returned **VERIFIED**, including read-back checks for all four public-access-block settings and default encryption.

The drift scenario captured a baseline, added a narrow public PostgreSQL/5432 ingress rule as an out-of-band change, saved the pre-remediation snapshot, reported `DRY_RUN`, restored the baseline with status **VERIFIED**, and completed a post-check with **NO_DRIFT**. Sanitized JSON artifacts and the two terminal screenshots are stored in `evidence/localstack-validation/20261205T221158Z-7a6e882b/`; Figures 39-40 in the consolidated report place the screenshots beside the validation chronology. The run took place entirely in LocalStack; no live AWS service was used or validated.


Final evidence-sanitization follow-up: an additional regression test now checks that LocalStack access-key identifiers used as state-map keys are redacted from retained JSON artifacts. The final fake-client unit suite passes **44 tests**. The successful LocalStack run evidence remains unchanged; only its sanitized copies were updated.

## 12. Reviewer follow-up: S3 remediation evidence (7 December 2026)

The reviewer noted that the first final-code S3 run started from a compliant bucket, so its dry-run had no repair to propose. Updated the guarded LocalStack validation runner to verify it begins from the configured compliant state, temporarily delete the isolated test bucket's public-access-block configuration and default-encryption rule, capture the resulting dry-run, execute both repairs, read the controls back, and confirm a compliant `NO_DRIFT` post-check. The runner restores the configured controls in a cleanup path if any intermediate step fails.

Run `20261207T082538Z-61666a0d` completed `PASSED` against LocalStack Community 4.8.1, account `000000000000`. S3 dry-run proposed `WOULD_SET_ALL_PUBLIC_ACCESS_BLOCKS` and `WOULD_ENFORCE_DEFAULT_ENCRYPTION`; execute returned `VERIFIED`; the post-check returned `NO_DRIFT`. The full suite remains **44 passed**. Sanitized artifacts are under `evidence/localstack-validation/20261207T082538Z-61666a0d/`.

The four terminal screenshots supplied for this run were preserved byte-for-byte under `evidence/localstack-validation/20261207T082538Z-61666a0d/screenshots/` and added to the report as Figures 41–44. They show saved run artifacts rather than a second execution.

Scope statement: this live drift-healer scenario injects security-group ingress drift only. IAM and S3 drift-healer reconciliation are supported by fake-client tests but were not injected in LocalStack. The S3 storage-guardrail playbook above was independently exercised with actual S3 control drift in LocalStack. The raw baseline files are temporary and deleted after each run; the previously recorded 5 December SHA-256 `3b12d550554f578fadaf8b4b5f667899a9419e611d1a632bff36451c35b7a4d6` cannot now be independently rechecked.
