# Identity and project management (Phase 3)

## Authentication design

- Initial administrator created by an interactive local operator command; no seeded credential or public registration. Login is case-insensitive for email.
- Argon2id password hashing (19 MiB, two iterations, one lane), 15-character minimum for new credentials, 128-character maximum. Existing hashes can be upgraded at successful login. Passwords are never included in response models.
- Random 256-bit opaque session identifiers and CSRF tokens; only SHA-256 digests persisted. Fixed absolute expiry defaults to eight hours. Logout and role/status changes revoke sessions; successful login rotates the prior session. Cookie SameSite=Strict; session HttpOnly; CSRF cookie readable by same-origin UI. Secure flag and __Host- cookie names automatically enabled with an HTTPS APP_ORIGIN. Browser clients must send the session's CSRF token in X-CSRF-Token on mutations and their exact Origin. Login itself requires the configured Origin.
- Database-backed atomic fixed-window login counters by normalized email and immediate peer address; default five per account and 50 per address every 15 minutes. Behind the default reverse proxy the address may be shared by users. Do not trust arbitrary forwarding headers. Proxy-level rate limits, counter/audit retention and abuse resistance require operational hardening before deployment.
- Invalid credentials return a generic response; hidden input in settings errors and generic request-validation errors. Mutation bodies limited to 64 KiB until ingestion-specific payload limits are introduced. No permissive CORS. HTTPS and trusted reverse-proxy configuration must be established before remote use.

Security design references: OWASP Password Storage and CSRF Prevention cheat sheets.

## Roles and project authorization

Each user has one system role (admin, analyst, developer or auditor); non-administrators need explicit project membership for project reads. This is deliberately simpler than arbitrary custom roles. Admins can register/update projects, administer accounts, assign/revoke membership and create/revoke project-scoped CI credentials. Analysts, developers and auditors are read-only for project metadata in this phase, while their future finding/remediation actions will be implemented in later phases. Auditors can retrieve project-specific audit records only for authorized projects. Admins can retrieve system-wide audit records. Unknown or unauthorized project IDs return 404.

Project status, criticality, exposure, branch, repository URL, deployment environments, owner and assigned analyst are stored. Owner and analyst assignments must be active members at assignment time, analyst assignments require analyst role. The owner/analyst must be reassigned before membership removal. Archive disables integration authentication; no gate functionality exists. Policies and detailed finding workflows arrive later.

## API

All routes prefixed by /api/v1. Session cookie and Origin/CSRF requirements apply as above. Pagination is limit (1–100), offset (>=0).

| Method | Path | Access |
|---|---|---|
| POST | /auth/login | Public with trusted origin |
| GET | /auth/me | Authenticated human |
| POST | /auth/logout | Authenticated human |
| GET/POST | /users | Admin |
| PATCH | /users/{user_id} | Admin |
| GET/POST | /projects | Member read / admin write |
| GET/PATCH | /projects/{project_id} | Member read / admin write |
| GET/POST | /projects/{project_id}/members | Admin |
| DELETE | /projects/{project_id}/members/{user_id} | Admin |
| GET/POST | /projects/{project_id}/credentials | Admin |
| DELETE | /projects/{project_id}/credentials/{credential_id} | Admin |
| GET | /integrations/me | Valid scoped bearer credential |
| GET | /audit-events | Admin globally; auditor with project membership |

New credentials expire in 1–90 days, return the secret once, and are restricted to a project and explicit scopes (scan:submit, scan:evaluate, sbom:submit). The database stores hashes, not tokens. Human cookies cannot authenticate integrations; integration tokens cannot authenticate human routes. Scan submission, SBOM ingestion and gate evaluation require their respective scopes. Archiving a project permanently revokes its existing integration credentials; reopening it requires issuing new credentials. Revocation, archival and integration writes serialize on the PostgreSQL project row. Introspection is not a scan or deployment approval.

## Example: issue credentials from a local authorized client

Use a Python script with HTTPX installed (dev requirements), not secrets passed on the command line. The local first admin must already exist.

```python
from getpass import getpass
import httpx

origin = "http://localhost:5173"
with httpx.Client(base_url=origin, timeout=10) as client:
    login = client.post("/api/v1/auth/login", headers={"Origin": origin},
                        json={"email": input("Admin email: "), "password": getpass()})
    login.raise_for_status()
    headers = {"Origin": origin, "X-CSRF-Token": client.cookies["sf_csrf"]}
    project = client.post("/api/v1/projects", headers=headers, json={"name": "Local demo"})
    project.raise_for_status()
    project_id = project.json()["id"]
    # Create credentials only when authorized: store the returned token in an approved
    # secret store, never logs, source code or command history.
    result = client.post(f"/api/v1/projects/{project_id}/credentials", headers=headers,
                         json={"name": "CI", "scopes": ["scan:submit"], "expires_in_days": 30})
    result.raise_for_status()
    # result.json()["token"] is sensitive and returned once.
    client.post("/api/v1/auth/logout", headers=headers).raise_for_status()
```

## Audit and limitations

Auth outcomes, account status changes, project/membership changes, issuance/revocation and denied authorization events are persisted with actor, action, resource, project, outcome, UTC timestamp and server-generated request ID. No HTTP mutation route for audit records; this is not a tamper-proof ledger. Current local database owner can modify records directly. There is no MFA, password reset or email verification in Phase 3. The administrator lifecycle is operator-controlled to prevent self-lockout; project and user management interfaces are intentionally minimal, with comprehensive management UI planned in Phase 11. Production needs separate DB privileges, HTTPS, retention policies, stronger abuse controls, and security review.

## Migration

Revision 0002_identity extends existing projects and adds users, sessions, memberships, credentials, audit events and login counters. Downgrade removes Phase 3 data: back up and use only in controlled development/test contexts.
