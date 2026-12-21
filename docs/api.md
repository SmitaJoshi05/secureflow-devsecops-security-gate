# API reference

The canonical OpenAPI for the running app is `/api/openapi.json`; interactive documentation is `/api/docs` (same-origin via the frontend). Routes below start with `/api/v1`. Abbreviations: **P** = `/projects/{project_id}`; **S** = `P/scans/{scan_id}`; **I** = `/integrations`. Expand these placeholders in requests.

## Authentication

Human requests use the session cookie issued by login; writes use exact configured Origin and the CSRF header matching the CSRF cookie. Admin users may manage users/projects/credentials/policies/exceptions; other human roles require membership for project reads. Analysts with membership may create risk assessments. Integrations authenticate with a project-scoped bearer credential, not human cookies.

| Method | Path | Access / purpose |
| --- | --- | --- |
| GET | /health, /ready | Liveness/readiness |
| POST | /auth/login | Origin-validated login |
| GET | /auth/me | Session identity |
| POST | /auth/logout | Logout |
| GET/POST | /users | Admin list/create |
| PATCH | /users/{user_id} | Admin update |
| GET/POST | /projects | List authorized projects / admin register |
| GET/PATCH | P | Project metadata / admin update |
| GET/POST/DELETE | P/members (DELETE adds user ID) | Admin membership management |
| GET/POST/DELETE | P/credentials (DELETE adds credential ID) | Admin credentials |
| GET | /integrations/me | Valid integration lookup |
| GET | P/overview | Project dashboard |
| GET | /audit-events | Administrator or member auditor with project filter |
| POST | P/scans | Integration `scan:submit` |
| GET | P/scans, S, S/findings | Authorized scan and evidence reads |
| GET | S/findings/{finding_id}/history | Observed finding history |
| POST | I/S/sboms | Integration `sbom:submit` |
| GET | S/sboms, S/sboms/{sbom_id}/components, S/sboms/{sbom_id}/changes | Inventory and observed changes |
| POST | S/risk-assessments | Admin / project analyst |
| POST | I/S/risk-assessments | Integration `scan:evaluate` |
| GET | S/risk-assessments, S/risk-assessments/{assessment_id}, S/risk-assessments/{assessment_id}/findings | Recorded assessments and scores |
| GET/POST | P/gate-policies/{environment} | Policy view / admin version creation |
| GET | P/gate-policies/{environment}/versions | Policy versions |
| POST | P/gate-policies/{environment}/preview | Admin validated policy preview |
| GET/POST/DELETE | S/gate-exceptions (DELETE adds exception ID) | Read / admin create or revoke |
| POST | I/S/gate-decisions | Integration `scan:evaluate` |
| GET | S/gate-decisions, S/gate-decisions/{decision_id} | Recorded decisions |

Status codes: 200 successful/replayed resource, 201 newly created snapshot, 204 logout/revocation or membership mutation, 401 unauthenticated/expired, 403 forbidden scope or role, 404 absent or inaccessible resource, 409 conflicts, 413 oversized payload, 415 unsupported evidence content type, 422 invalid input, 429 login throttling, 503 readiness failure.

A 201 gate response can contain **BLOCK**; evaluate the decision and expiry, not just HTTP status. Use the CLI to enforce exit codes and response consistency.

## Request examples

See [identity](identity.md) for session and credential examples, [ingestion](ingestion.md) for evidence envelope, [SBOM](sbom.md) for inventory submission, [risk](risk.md) for assessment requests, [gate](gate.md) for policy/exception/evaluation and [CI/CD](cicd.md) for end-to-end automation. Never include genuine tokens in examples or logs.
