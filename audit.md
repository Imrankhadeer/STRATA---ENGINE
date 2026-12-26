# Ternline Production Readiness Audit

**Scope:** Targeted static review of authentication, assistant behavior, defense actions, simulation/demo functionality, email delivery, and deployment health. This is an issue inventory, not a full security assessment. No files were changed during the reviews that produced these findings, and tests were not run.

## Critical

### Exposed credentials in `.env`

**Location:** `.env:30,37–40`

The project environment file contains populated API and SMTP credentials. `.gitignore` excluding `.env` does not protect credentials that have already been committed, shared, or otherwise exposed.

**Action:** Revoke and rotate the credentials; inspect repository history and access logs; supply deployment secrets through a dedicated secret manager.

## High priority

### Password-reset token may be accepted without an expiry

**Location:** `backend/api/auth.py:461–470`

Expiry is rejected only when an `exp` value is present. A token without that field may proceed to change the password.

**Action:** Require a non-null expiry in the future; add tests for missing, expired, and valid expiry values.

### Password change lacks tenant and active-account checks

**Location:** `backend/api/auth.py:363–393`

The user lookup is based on the auth principal without constraining it to the auth tenant or explicitly rejecting inactive users. This differs from tenant-scoped human-session validation in `backend/core/auth.py:253–257`.

**Action:** Require a verified human session, query by both principal and tenant, and reject inactive accounts. Add cross-tenant and inactive-user tests.

### Defense webhook actions can claim success without dispatch

**Location:** `backend/defense/adapters.py:340–375, 379–408`

When no valid HTTP webhook URL is configured, dispatch can return success with `webhook_url: "internal_simulation"`; rollback also reports success without dispatching. A containment workflow can therefore look complete although no external action occurred.

**Action:** Return an explicit failure or unsupported status when an action was not dispatched; only report success after the configured integration confirms completion. Test absent, invalid, failed, and successful webhook cases.

### Assistant substitutes canned answers when the model is unavailable

**Location:** `backend/api/assistant.py:367–376, 398–415, 441–465`

The deterministic fallback includes hard-coded health statements (for example, PostgreSQL operational status) that may not represent actual system state. It is reached when the model is unavailable or errors, even though production configuration rejects the mock provider.

**Action:** Fail clearly when the model is unavailable, or build fallback responses only from verified live status data and label them as such.

### Production deployment script may succeed despite failed health checks

**Location:** `deploy-prod.sh:111–129`

The health loop prints logs after repeated failures but does not appear to fail the deployment. Automation may report a broken deployment as successful.

**Action:** Exit non-zero if health does not recover within the timeout; include container status and relevant logs in the failure output.

### Redis health checks may fail deployments when Redis is absent/unavailable

**Location:** `backend/main.py:359–376`; `docker-compose.prod.yml:63–67`

Health is reported unhealthy when Redis is unavailable. Confirm Redis is mandatory in every supported deployment and make readiness semantics match that requirement.

**Action:** Distinguish required dependencies from optional/unconfigured Redis; verify behavior during Redis outage and in deployments without Redis.

### New registrations may lack required tenant provisioning

**Location:** `backend/api/auth.py:97–137`; compare `backend/main.py:225–247`

Registration creates a tenant, user, and owner membership but does not create an API key or defense policy, while startup bootstrap creates a policy. Depending on downstream workflows, a new workspace may be incomplete.

**Action:** Define a single first-tenant provisioning path, including required policy and credentials, or make subsequent onboarding explicit. Add an end-to-end new-tenant test.

## Medium priority

### Simulation router is mounted in the application

**Location:** `backend/main.py:25,107`; `backend/api/simulation.py:197–278`

The simulation API is included in the runtime and generates synthetic telemetry. Its execution is guarded outside development, but it remains a user-facing simulation workflow in non-production deployments.

**Action:** If simulations are not a product feature, remove the router and related endpoints. Otherwise isolate them as an explicitly licensed/controlled drill feature and verify they cannot be enabled in production.

### Non-production email fallback reports success without sending

**Location:** `backend/core/email.py:192–198`

When SES and SMTP are unavailable outside production, the code logs a mock dispatch and returns `True`. Local registration/reset flows can appear to deliver email when no email was sent.

**Action:** Return a distinct simulated/not-sent result or fail visibly; do not treat logging as delivery.

### Authentication rate limiting is process-local and unbounded

**Location:** `backend/core/security.py:89–118`; use in `backend/api/auth.py:275–291`

In-memory rate-limit state is not shared across workers/instances, and cleanup occurs only when an identifier is checked. Limits can be bypassed across instances and state can grow with unique identifiers.

**Action:** Use shared expiring storage in deployed environments, bound state, and consider limits by IP as well as normalized account identifier.

### Development startup seeds a fixed all-permissions API key

**Location:** `backend/main.py:170–197`; `AGENTS.md:36–45`

Development startup seeds a documented reusable bearer key with all permissions. Exposure of development mode would provide broad access.

**Action:** Prevent development mode from being publicly deployed; avoid reusable credentials and restrict seeded permissions.

## Low priority

### Development session endpoint returns a fixed test API key

**Location:** `backend/api/simulation.py:312–337`

The development-only `/demo/session` endpoint returns a hard-coded test key and fallback tenant/app identifiers.

**Action:** Remove it if demo/session helpers are not wanted, or ensure it is excluded from production builds and cannot be enabled through misconfiguration.

## Findings excluded as development/test-only

- The mock investigator implementation is deterministic (`backend/investigation/adapters.py:82–90`); production/staging validation rejects `INVESTIGATOR_PROVIDER=mock` (`backend/config.py:103–129`).
- Baseline tenant/key seeding is identified as development-only and guarded in startup (`backend/main.py:133,173–204`).
- Documentation, test fixtures, and UI input placeholders were not counted as fake production behavior by themselves.

## Verification limits

These findings came from targeted static inspection. No tests, builds, deployment commands, or runtime checks were performed. Validate each item against supported deployment configurations and existing tests before remediation.
