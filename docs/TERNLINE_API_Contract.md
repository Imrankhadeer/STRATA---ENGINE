# Ternline console integration contract

`/console` and `/console.html` serve the API console and account screens. Use same-origin HTTPS or loopback HTTP for development. The console sends requests to relative API paths; a separately hosted frontend must proxy `/api/` and `/v1/` to the backend, as configured in `vercel.json`. Operators do not need to enter a backend address. Older console tools remain available at `/console-legacy.html`.

## Authentication and tenancy

1. `POST /api/v1/auth/login` with `{email,password}` issues a workspace-bound `access_token`.
2. `GET /api/v1/auth/me` returns `OperatorProfile`, including `tenant_id`, `is_human`, `permissions`, and optional `user` with `full_name` and `email`.
3. `GET /api/v1/workspaces` returns the operator's memberships as an array (`id`, `name`, `role`, `is_current`). Use `POST /api/v1/workspaces/switch` with `{tenant_id}` and replace the bearer token with the result. The console verifies the new tenant through `/auth/me` before loading records. `X-Workspace-ID` is not an authorization input.
4. Tokens are held in JavaScript memory. On 401 the UI clears the session; on 403 it presents an authorization error. Sign-out is local, not a global token revocation. Versioned human sessions must still have active workspace membership, and effective permissions cannot exceed the current membership role.
5. Account screens use `POST /api/v1/auth/{register,resend-verification,verify-email,forgot-password,reset-password}`. Both existing console email URLs and the `/verify-email` and `/reset-password` entry points are supported. The token is removed from the address bar after the page reads it and submitted only to the same-origin account API.

## Reads

All routes below are prefixed with `/api/v1` unless indicated. Collection paging uses `limit` and `offset` with raw-array results except for detection coverage, which is paged locally. Applications, rules and keys retain their unpaged behavior for older clients that omit paging parameters. The UI can infer the end from a short page, not total size; the last full page can be followed by an empty page. Searches are not exposed where the corresponding server endpoint does not support them.

| View | Read routes and shape |
|---|---|
| Overview | `GET /ops/overview` returns `security_posture`, `investigations`, `rules`, and `recent_findings`. The console displays five workspace counts and the actual recent findings; no time filter applies. |
| Event explorer | `GET /events` accepts `from` (inclusive) and `to` (exclusive), `q`, `service_id`, `trace_id`, `severity`, `app_id`, `event_type`, and paging. `GET /events/{event_id}` returns a canonical event record. |
| Threat hunting | `GET /events/search` returns `{events, summary, comparison, query_window}`. The UI sends `q`, `from`, `to`, `limit=50`, `offset=0` and shows the match count plus the first page. `q` is a case-insensitive literal search over event type, service, trace and source/target resources, not a detector or natural-language hypothesis. |
| Findings | `GET /findings` and `GET /findings/{finding_id}` return canonical findings and their stored evidence. |
| Incidents | `GET /incidents` and `GET /incidents/{incident_id}` use `assigned_to`, `summary`, and the incident detail's linked records. |
| Threat intelligence | `GET /threat-intelligence` and `GET /threat-intelligence/{ioc_id}` use `ioc_id`, `ioc_type`, and `is_active`. |
| Deep Investigation | `GET /investigations` and `GET /investigations/{investigation_id}` use `verdict`, `completed_at`, and the persisted report. The console exposes canonical report JSON rather than inventing an evidence timeline. |
| Detection coverage | `GET /threat-intelligence/mitre-coverage` returns `{total_techniques_covered, techniques, last_evaluated_at}`. Technique details come from the returned row. A mapping is not a replay result or evidence of detector effectiveness. |
| Service topology | `GET /topology?from=…&to=…` requires offset-aware timestamps and a window of at most seven days. `nodes` contain `id`, `group`, `event_count`, `findings`; `edges` contain `a`, `b`, `trace_ids`. Relationships are undirected, only from stored services sharing an application and trace ID. Node IDs identify service names; names observed in multiple apps are grouped accordingly. Findings are open records directly linked to an event in the sample. |
| Applications | `GET /apps` and `GET /apps/{app_id}` describe registered applications; there is no `/identities` inventory. |
| Rule registry | `GET /rules` and `GET /rules/{rule_id}` display saved declarative rule versions, state, replay metrics and approval records when present. |
| Active Defense | `GET /defense/actions`, `GET /defense/actions/{action_id}`, `GET /defense/policy`. The displayed state and execution, verification and rollback data come from persisted responses. |
| Integrations | `GET /keys` lists redacted metadata. The console uses that returned row for details; there is no `/keys/{id}` read. |
| Audit | `GET /defense/audit` lists response transitions (`log_id`, `action_id`, `transition_trigger`), not a global audit log. Detail displays the selected returned row. |
| Settings | Shows the authenticated operator and backend address using `/auth/me`. Public `/health` remains available to deployment monitoring. |

Topology caps: 2,000 source events, 500 finding references, 16 services per trace, 2,000 edges, and eight evidence IDs per edge. `complete` is false when these data limits truncate the result. It does not certify full network visibility or safety. The browser pages the graph in groups of up to 36 visible nodes.

## Writes used by the console

| Method and path | Body and behavior |
|---|---|
| `POST /incidents` | `{title,summary}`; other native creation fields are available in OpenAPI. |
| `PATCH /incidents/{id}` | `{status,summary}` for fields exposed by the console. |
| `POST /findings/{id}/feedback` | `{status,reason}`; status is `open`, `resolved` or `false_positive`. |
| `POST /threat-intelligence` | `{value,ioc_type,source}`; OpenAPI defines allowed types and optional fields. |
| `POST /investigations/{finding_id}` | No body; runs the existing evidence-backed workflow and returns the report. |
| `POST /rules` | `{title,description,target_detector,parameters}`; parameters must follow the selected detector's declarative schema. |
| `POST /rules/{id}/validate`, `/activate` | No body. Validation returns replay metrics; activation remains gated by the backend. |
| `POST /rules/{id}/approve`, `/disable`, `/rollback` | `{rationale}` for approval and rollback, `{reason}` for disable. |
| `POST /defense/actions/plan/{finding_id}` | No body. The existing planner derives eligible actions from evidence and policy, not free-text operator-provided targets. |
| `POST /defense/actions/{id}/approve`, `/reject`, `/rollback` | `{rationale}`; server checks permissions, state, and approval separation. |
| `POST /defense/actions/{id}/execute` | No body. Inspect the actual returned status; verification is part of the existing executor, not a standalone endpoint. |
| `POST /apps` | `{app_id,name,environment}`. A successful create can return a one-time key; do not share or retain it in browser storage. |
| `POST /keys` | `{app_id}`; optional expiry and scopes in OpenAPI. |
| `POST /keys/{id}/rotate`, `/revoke` | No body. Rotation returns the newly issued secret once; revocation returns backend status. |

SDK event ingestion is `POST /v1/events` (or `/v1/events/batch`) with separately scoped application credentials, not the operator token. HTTP 202 means accepted, not independently verified detection or response completion.

FastAPI generates the updated specification at `/openapi.json` where enabled; production continues to follow its existing schema exposure settings. No database schema changes are required for this integration.
