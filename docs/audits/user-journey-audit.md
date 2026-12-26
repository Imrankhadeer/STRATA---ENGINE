# Ternline console: user journey audit

## Executive summary

Audited the `/console` replacement on repository revision `0f4424c` plus the working-tree `console.html`. The console now reads the same-origin Ternline API; no schema, router, deployment configuration, or production data was changed. Chromium/Playwright exercised FastAPI and a disposable local PostgreSQL database at 1280×800 and 390×844. Roles: workspace owner, restricted viewer, and a scoped ingest key used for one benign fixture event. SMTP, SES, Redis, and external investigator calls were not used.

All 13 navigation screens were exercised as an owner (including purposeful empty states). Browser runs also covered representative related-record drawers, the authentication gate, key management, workspace switching, and role restrictions. No blocker was found in those completed journeys. Stage two closed the manual defense execution/rollback gap for supported containment and corrected the low-volume burst heuristic. It changed the existing backend handlers, not the routes, database schema, or deployments. This was not an API security audit or a full production acceptance test.

## Route and navigation map

```text
Sign-in gate -- login / verify / key --> Overview
Email link -- verify --> Console; reset link -- reset --> Sign-in gate
Any view -- sidebar / command palette --> Another view
Any view -- workspace selection --> Same view, new tenant; previous record drawer cleared
Overview -- triage --> Findings or incidents -- source event / report --> Event explorer / Deep Track
Event detail -- trace --> Filtered Event explorer <-- trace/app -- Topology / Registered applications
Threat Intel -- match --> Event or indicator detail; MITRE --> Technique detail
Incident, finding and rule review -- confirmed API write --> Refreshed record
Defense queue -- approve --> Confirm execution --> Verified containment -- confirm rollback with rationale --> Rolled back; audit record
Settings -- sign out --> Sign-in gate
```

For the hash routes below, `/console`, `/console/`, and `/console.html` serve the same shell. `:id` is encoded and the API resolves the record for the signed-in tenant. A 404 or 403 is shown in the drawer; the parent view remains available.

| Route/state | Entry and exit | Role/condition | Source | Coverage |
|---|---|---|---|---|
| `/console` sign-in gate | Credentials, registration, lost password, resend, manual token, API key | Unauthenticated | `console.html:877–923,1320–1352` · `backend/api/auth.py` | PASS operator registration/verification/sign-in and reload; other branches below |
| `/verify-email`, `/reset-password` | Email callback link or manual token; return to console/gate | Token required | `console.html:1559–1582` · `backend/api/auth.py:162,439` | PASS verification with stored fixture token; STATIC ONLY reset |
| `#overview` | Default; timeline range, pipeline, activity drawer, triage | Authenticated | `console.html:988–1019` · `backend/api/ops.py:202`, `backend/api/events.py:345` | PASS empty/populated, range, initial polling controls |
| `#events`, `#events/event/:id` | Navigation, event row, source/trace links; filter and historical-search drawer | Authenticated | `console.html:1020–1030,1171–1176,1355–1364` · `backend/api/events.py:73,149,437` | PASS filters, history, real ingest and deep link |
| `#incidents`, `#incidents/finding/:id`, `#incidents/incident/:id` | Queue selector or overview finding; detail, evidence, report and edit/create | Permissions vary by operation | `console.html:1031–1041,1177–1189` · `backend/api/findings.py`, `backend/api/incidents.py` | PASS incident create/edit/reload and representative finding detail |
| `#iocs`, `#iocs/ioc/:id` | Indicator registry; add, inspect, match and deactivate | `threat_intel:read`; writes require `threat_intel:write` | `console.html:1042–1050,1190–1193,1366–1372` · `backend/api/threat_intel.py` | PASS owner create/match/deactivate and viewer read-only controls |
| `#deeptrack`, `#deeptrack/investigation/:id` | Reports list or linked finding; citation links back to events | Investigating is shown only to permitted humans | `console.html` (`deeptrack`, `detailBody`) · `backend/api/investigations.py:410,796,852` | PASS list and linked stored report; provider run NOT RUN |
| `#mitre`, `#mitre/technique/:id` | Coverage view; technique detail | `threat_intel:read` | `console.html:1056–1065,1198,1212–1232` · `backend/api/threat_intel.py:71` | PASS coverage view; STATIC ONLY drill-down |
| `#topology` | Navigation; sampled service rows and cross-service traces to explorer | Authenticated; up to 200 recent events per scope | `console.html:1066–1089` · `backend/api/events.py:73` | PASS observed service; multi-service branch NOT RUN |
| `#assets`, `#assets/app/:id` | Navigation or footer, registered app and telemetry details; link to events | Authenticated; registration needs `keys:write` | `console.html:1090–1095,1199–1201` · `backend/api/apps.py:61,131,213` | PASS registry/registration and tenant isolation; app drawer STATIC ONLY |
| `#rules`, `#rules/rule/:id` | Registry; proposal, replay validation, record/history drawer, review, activate or disable by status | Human with appropriate write permission for controls | `console.html` (`rules`, `detailBody`, `submit`) · `backend/api/rules.py` | PASS registry, proposal, replay and history; approval/activation/disable NOT RUN |
| `#defense`, `#defense/action/:id` | Defense list, policy read, action review, execution, supported rollback | Server-side action/policy permissions and dual custody | `console.html` (`defense`, `actionDetail`, `submit`) · `backend/api/defense.py` | PASS empty/populated views, approve/execute/rollback on a local fixture and viewer restrictions |
| `#integrations` | Application integration link, register app, provision/rotate/revoke key, one-time secret | `keys:read`/`keys:write` for key operations | `console.html:1111–1121,1312–1319,1388–1394` · `backend/api/apps.py`, `backend/api/keys.py` | PASS register/provision/rotate/revoke and viewer restriction |
| `#audit` | Defense transitions; link to recorded action | `defense:actions:read` | `console.html` (`audit`) · `backend/api/defense.py` | PASS empty and populated logs; authenticated rollback actor recorded |
| `#settings` | Profile button/sidebar; operator, workspace, membership, appearance | Workspace writes require appropriate role | `console.html:1128–1147,1287–1311` · `backend/api/workspaces.py` | PASS workspace creation/switch, add member and signed-in settings |

## Journey coverage

| User intent | Coverage and verified outcome |
|---|---|
| Verify a new operator | PASS weak-password feedback, new account, verification callback, authenticated initial view, reload. Email delivery BLOCKED by sandbox configuration. |
| Sign in, recover credentials, sign out | PASS failed-login feedback then successful login, and sign-out. Reset, resend, and change-password controls STATIC ONLY. Direct browser sign-in with a scoped key NOT RUN (a scoped key was verified by successful fixture ingestion). |
| See posture and find an event | PASS empty and populated overview, range, polling control, scoped filtering with no-results recovery, historical search, record reload, trace navigation; successfully retried a simulated 503. Poll timer at 15 seconds and populated activity drawer NOT RUN. |
| Manage findings and incidents | PASS manually create an incident and edit its status/summary, verify persisted result, resolve a fixture finding and open its linked report. Incident grouping and additional incident states NOT RUN. |
| Compare an indicator to telemetry | PASS register a benign domain indicator, match it, deactivate, and observe viewer write controls absent. |
| Inspect case evidence, topology and coverage | PASS observed service and ATT&CK screen, empty and populated event data. Findings-to-report uses stored fixtures, not a live model. Cross-service trace and technique drawer NOT RUN. |
| Review detection and defense state | PASS rule proposal, replay and history; approve, confirm execution, verify containment, roll back with rationale, reload persisted result, and check actor in the audit log. The action was a temporary IP block in a disposable single-worker instance. External provider changes and rule approval/activation/disable were NOT RUN. |
| Integrate an application and manage credentials | PASS register, capture one-time fixture key, ingest an ordinary request, provision a second key, rotate, revoke, and see persisted key list statuses. |
| Manage workspace access | PASS create/switch, prevent prior workspace telemetry from appearing, add a second operator as viewer; viewer can read but cannot list keys or add indicators. Rename, role update, member removal, developer/analyst roles NOT RUN. |
| Operate the console on a small screen / keyboard | PASS mobile navigation, scoped workspace switch, command palette, event drawer and Escape. Theme/density and full keyboard/accessibility matrix NOT RUN. |

## Prioritized findings

### F-01 · MAJOR (original) · RESOLVED for supported manual containment

**RUNTIME VERIFIED AFTER FIX.** Authorized operators can explicitly execute approved, unexpired actions and roll back temporary IP blocks and rate limits at Ternline's ingestion perimeter. The console shows provider-reported outcomes rather than treating HTTP 200 as success. The backend rejects invalid rollback states and mismatched actor assertions; failure to reach a previously used Redis store is recorded as a failed rollback. Viewer sessions did not receive the controls. See `console.html` (`actionDetail`, `submit`), `backend/defense/executor.py`, and `backend/defense/rollback.py`.

**Remaining scope:** Policy editing remains outside the console. The console does not offer credential reactivation or pretend to reverse external webhook actions; external rollback is not implemented by the webhook adapter.

### F-02 · MINOR (original) · RESOLVED · A single event was labeled a burst

**RUNTIME VERIFIED AFTER FIX.** One ordinary event still appeared on the chart without a burst alert. `backend/api/events.py` now requires at least five events in the peak and at least three complete comparison intervals. It compares the peak against three times the other intervals' mean, floored at one event. API tests cover empty, single-event, sparse, steady, insufficient-baseline, and burst windows.

**Remaining scope:** The fixed heuristic was not calibrated against production traffic.

## Unverified coverage and environment limits

- The route and journey tables distinguish screens from completed workflows. No external investigator, SMTP/SES delivery, production identity/email data, Redis/SSE, scaled telemetry, or production hosting was tested.
- No synthetic host inventory, service risk, or directional edges are presented as facts. Assets use registered applications; topology derives observed relationships from sampled trace IDs; the audit view reports defense transitions only.
- Stage-one evidence is local in `%LOCALAPPDATA%\Temp\opencode\ternline-console-evidence`; stage-two captures and the isolated Uvicorn log are in `ternline-stage2-evidence` under the same parent. Disposable databases were dropped after the runs. JavaScript syntax and `git diff --check` were also checked.
