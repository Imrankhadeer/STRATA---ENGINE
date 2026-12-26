# Production readiness remediation

## Critical — [MANUAL ACTION REQUIRED]

`.env` is ignored and untracked on this branch, but appears in Git history. The live file was not modified. Supply secrets through the deployment secret manager, not tracked templates.

1. Revoke the exposed investigator API key and SMTP credentials at their providers. Issue least-privilege replacements through the provider consoles, and also rotate any other credentials found in historical copies.
2. Review repository history, forks, CI artifacts, and sharing/access logs; coordinate any history cleanup with repository administrators. History cleanup does not substitute for revocation.
3. Review investigator and SMTP provider logs for unexpected activity and preserve evidence before retention expires.
4. Inject replacements through the secret manager, redeploy, and verify investigator and email delivery without logging credential values.

## Audit findings

| Priority | Status | Remediation |
| --- | --- | --- |
| High | [FIXED] | Password reset requires an expiry strictly in the future. |
| High | [FIXED] | Password change requires an authenticated human and an active, verified account in the session tenant. |
| High | [FIXED] | Webhook delivery requires HTTP 2xx; missing/invalid configuration, dispatch failures, and unsupported rollback are reported explicitly. |
| High | [FIXED] | Assistant model unavailability returns 503; the development mock is labeled and does not claim live system health. |
| High | [FIXED] | Deployment exits nonzero on readiness timeout and emits container status and recent logs. |
| High | [FIXED] | Redis readiness uses the configured dependency requirements; bundled production Compose still requires Redis. |
| High | [FIXED] | Registration and production bootstrap share tenant/default observe-policy provisioning; registered operators explicitly provision API credentials after verification. |
| Medium | [FIXED] | Simulation is mounted only in explicitly opted-in development, never in production or staging. |
| Medium | [FIXED] | Email fallback reports not sent; resend and password-reset responses remain non-enumerating. |
| Medium | [FIXED] | Rate limits use expiring Redis counters when configured and bounded process-local counters when fallback is permitted; both client IP and normalized identifier are checked. |
| Medium | [FIXED] | Development startup no longer seeds a fixed, privileged API key. |
| Low | [FIXED] | Removed the credential-returning demo-session endpoint and migrated the backend acceptance caller and tests. |

## Verification and regressions

- [FIXED] Added finding-details regression coverage for read-only report lookup and cross-tenant rejection, plus event-recheck coverage for active tenant rules, repeated requests without persisted findings, and cross-tenant rejection. Both updated test files passed: **12 passed**.
- [FIXED] Full pytest: **386 passed, 1 skipped, 0 failed**, compared with **351 passed, 14 failed, 1 skipped** at baseline. The follow-up corrected a defense-policy ID collision, isolated shared test data, and made investigation expectations independent of live provider settings. The verification run disabled SMTP and used no live Redis or investigator credentials.
- `bash -n deploy-prod.sh` and `git diff --check` passed. No staging or production rollout was attempted.

## Blocked

- [FIXED] `python -m mypy --explicit-package-bases --ignore-missing-imports backend` passes across all **64 backend files**. After the lint cleanup, `pytest --ignore=tests/test_offensive_exploit_suite.py` reported **377 passed, 1 skipped**, and shell syntax and `git diff --check` passed. The full-suite result above predates the lint cleanup.
- [FIXED] Corrected import ordering (`I001`) and the UTC alias (`UP017`) in `tests/test_offensive_exploit_suite.py` without changing its test logic. Reran backend mypy, deployment shell syntax, and `git diff --check` successfully; the defensive pytest rerun again reported **377 passed, 1 skipped**.
- [FIXED] The rule-schema rejection test now expects Pydantic's `ValidationError` rather than accepting any exception. The targeted test passed; repository-wide Ruff, backend mypy, deployment shell syntax, and `git diff --check` passed. The rest of that test file was not rerun after the lint cleanup.
- [MANUAL ACTION REQUIRED] Verify migrations, readiness, email, and webhook delivery in staging before production sign-off; no staging deployment was verified.
- [MANUAL ACTION REQUIRED] Revoke any legacy seeded development key that remains in an existing database. Removing startup seeding does not revoke records already created. Update any external demo clients to supply their own scoped credentials.
