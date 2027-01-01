# Ternline console compatibility audit

Scope: routes, detail conventions, and mutations expected by the supplied console and contract. Statuses in the **Before** column describe compatibility with that proposal, not whether an existing backend route returned 200. See the [deployed contract](TERNLINE_API_Contract.md) for exact request and response conventions.

## Architecture reviewed

- **HTTP and persistence:** FastAPI routers in `backend/api`, PostgreSQL/SQLAlchemy models in `backend/models.py`, and existing Alembic schema. Persisted entities include users, memberships, tenants, applications, keys, events, findings, incidents and links, reports, rule versions, defense policies, actions and audit transitions, and IOCs. No independent identity/asset graph store exists. The topology read is derived from tenant-filtered stored events and finding references.
- **Authentication and authorization:** The API distinguishes application ingestion keys and operator JWTs. Tenant comes from the authenticated credential, not a browser header. Switching workspace already had a token exchange. This integration adds live membership/role checks to versioned human sessions and permission checks to console telemetry, finding and investigation paths. Existing rule and defense mutation checks remain server-side.
- **Detection and investigation:** Ingestion and the Python SDK (`sdk/cyber_engine/client.py`) keep their existing single/batch contracts. Fast Track remains the deterministic baseline, correlation and rule-registry path. Deep Investigation retains its existing evidence collection, provider and quality checks. Rule changes still use declarative proposals, replay validation, approval and activation, not arbitrary scripts.
- **Defense:** Existing planning, policy, approval, executor, verification and rollback remain in place. No new action types, adapters, or automated response paths were added. A proposed, dry-run, or failed action is not presented as containment.

## Endpoint matrix

Prefixes are `/api/v1` except where stated. For grouped operations the **Before** status applies to every listed operation.

| Proposed operation(s) | Before | Resolution |
|---|---|---|
| `POST /auth/login` | Implemented | Reuse; select the current active membership or an authorized fallback. |
| `GET /auth/me` | Incompatible | Use typed nested profile and effective permissions. |
| `GET /workspaces` | Incompatible | Use `id`; exchange tokens via existing `POST /workspaces/switch` rather than trusting a header. |
| `GET /ops/overview` | Incompatible | Consume native tenant rollups and recent findings, not proposed timeline and workload keys. |
| `GET /events` | Partially implemented | Add bounded time-pair validation, literal search and a stable tie-breaker. |
| `GET /events/{id}` | Implemented | Reuse canonical details; require read scope. |
| `GET /events/search` | Incompatible | Consume `events` and `summary`, add `q`; do not treat hypothesis text as a query language. |
| `GET /findings` | Partially implemented | Keep `limit` and `offset`; show real detector ID and remove unsupported generic search. |
| `GET /findings/{id}` | Implemented | Reuse stored evidence and source event link. |
| `PATCH /findings/{id}` | Missing | Use existing `POST /findings/{id}/feedback`, with permission and `reason` validation. |
| `GET /incidents`, `GET /incidents/{id}` | Partially implemented | Use canonical incident fields; remove unsupported generic search. |
| `POST /incidents`, `PATCH /incidents/{id}` | Incompatible | Send native `summary` and update fields; remove unsupported note and link fields from the update form. |
| `GET /threat-intelligence`, `GET /threat-intelligence/{id}`, `POST /threat-intelligence` | Incompatible | Use `ioc_id`, `ioc_type`, `is_active` and native creation fields. |
| `GET /investigations`, `GET /investigations/{id}` | Incompatible | Use verdict/completion fields and saved report JSON. |
| `POST /investigations/{finding_id}` | Partially implemented | Existing workflow does not accept `rationale`; send no body. |
| `GET /threat-intelligence/mitre-coverage` | Incompatible | Read the native `techniques` array and distinguish mapped coverage from validation. |
| `GET /threat-intelligence/mitre-coverage/{id}` | Missing | Inspect the returned row; no detail API needed. |
| `GET /topology` | Missing | Add bounded, tenant-scoped passive shared-trace graph with explicit completeness. |
| `GET /apps`, `GET /apps/{id}` | Partially implemented | Consume canonical app fields and add optional server paging. |
| `POST /apps` | Incompatible | Send `app_id` and surface one-time issuance on the actual response. |
| `GET /identities`, `GET /identities/{id}` | Missing | Not an authenticated identity-inventory source; removed the unsupported control. |
| `GET /rules`, `GET /rules/{id}` | Partially implemented | Use the native list and versioned detail; add optional server paging. |
| `POST /rules` | Incompatible | Send native detector parameters; no executable logic field. |
| `POST /rules/{id}/validate`, `/activate` | Partially implemented | No generic rationale accepted; show native responses. |
| `POST /rules/{id}/approve`, `/rollback` | Implemented | Reuse relevant rationale and existing lifecycle gates. |
| `POST /rules/{id}/disable` | Incompatible | Send `reason`. |
| `GET /defense/actions`, `GET /defense/actions/{id}` | Partially implemented | Use `target_entity_id` and native action states. |
| `GET /defense/policy` | Implemented | Display persisted policy via the existing endpoint. |
| `POST /defense/actions/plan/{finding_id}`, `POST /defense/actions/{id}/execute` | Incompatible | Use bodyless native operations. No arbitrary action type or target inputs. |
| `POST /defense/actions/{id}/approve`, `/reject`, `/rollback` | Implemented | Preserve existing rationale, RBAC, separation of duties and transitions. |
| `POST /defense/actions/{id}/verify` | Missing | No standalone operation; use verification state from the existing executor. |
| `GET /keys` | Incompatible | Read `is_active` and redacted metadata, enforce key-read permission and add optional server paging. |
| `GET /keys/{id}` | Missing | Use the redacted list row. |
| `POST /keys` | Partially implemented | `app_id` is accepted; free-text `name` was not used by the server. |
| `POST /keys/{id}/rotate`, `/revoke` | Partially implemented | Use native bodyless operations; do not claim server-recorded rationale. |
| `GET /defense/audit` | Incompatible | Use transition records (`log_id`, `action_id`, `transition_trigger`). |
| `GET /defense/audit/{id}` | Missing | Inspect the returned audit row. |
| `GET /health` | Implemented | Keep for operational probes; console settings show authenticated session context. |
| `POST /v1/events` | Implemented | Keep existing SDK/wire format. No browser-generated sample telemetry. |

## Prioritized plan

1. **P0: authorization and scope.** Use signed-token exchange, enforce live membership on versioned sessions, validate search ranges, keep writes permission checked, and surface errors without claiming success.
2. **P1: useful console.** Replace the HTML, preserve account and legacy routes, reconcile native shapes and lifecycle inputs, and add passive topology and exact event/hunt search. Exercise tenant pivots over real PostgreSQL records.
3. **P2: scale and operations.** Add cursor pagination and overview aggregation if workload warrants them. Add a tenant-wide audit or identity inventory only when data semantics and sources are defined.

## Remaining limitations

The console does not offer global audit, observed identities, saved hunts, hunt pagination beyond the first 50, investigation streaming, an overview timeline or review queue, independent defense verification, per-edge drill-down on the server, or an exhaustive network graph. Existing legacy and API features were not removed, but retaining them is not an end-to-end certification. Offset paging is not snapshot pagination. No migration is included; a legacy account without an explicit workspace membership needs an administrator to restore its membership rather than the API silently assigning it.

## Verification

A focused PostgreSQL regression run passed **83 tests**. It included unit graph construction, API search and pagination, tenant and permission checks, session revocation and role changes, API key issuance and rotation with real ingestion requests, findings and incident workflows, investigation lists, and defense endpoints. The real Chromium test used a local HTTP server and PostgreSQL, with no intercepted browser responses: keyboard sign-in, incident creation and readback after reload, literal event filtering, detail drawer, workspace switch, and topology at desktop and 390 × 844 mobile sizes. Browser screenshots included desktop and mobile scrolled views. JavaScript syntax, unique static IDs, Python compilation, and focused Ruff checks passed. Live external investigation or response providers and production cross-origin deployment were not certified.

To reproduce the focused run (install Playwright and its Chromium runtime to include the optional browser test):

```text
python -m pytest tests/test_api_console.py tests/test_events_api.py tests/test_user_auth_and_email_verification.py tests/test_authorization_remediation.py tests/test_api_keys.py tests/test_milestone5_e2e_console_workflow.py tests/test_investigations_list.py tests/test_defense_endpoints_completion.py tests/test_phase2_threat_intel_and_incidents.py -q
```
