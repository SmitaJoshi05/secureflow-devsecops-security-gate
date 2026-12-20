# Foundation design

- FastAPI application factory validates DB settings before launching. SQLAlchemy builds the URL without interpolating credentials. No arbitrary repository execution occurs.
- Readiness returns 503 if database access fails or the installed migration revision differs from the application migration head. Liveness does not depend on PostgreSQL.
- There is one initial project identity table. Phase 3 adds membership, authentication, policy-related metadata and project endpoints.
- PostgreSQL is the target runtime; SQLite is only a portable test dialect. Migration tests can run with PostgreSQL using a disposable database.
- API and frontend share a public origin through the dev proxy or container Nginx. There is no permissive CORS configuration.
- Dependency manifests are pinned; npm lockfile is checked in. Container images and GitHub Actions are currently version-tagged; immutable pinning/review belongs to integration and hardening.
- Local Compose uses one DB owner role to migrate and query for convenience. Production must use separate restricted runtime and migration roles. Local deployment binds to loopback and does not support public access.
- The UI reports actual backend readiness; it does not invent scanner findings, metrics or approved decisions.
- No scanner integration, security policy evaluation or authorization is implemented in Phase 2.

The GitHub workflow is a testing pipeline, **not a deployment security gate**.

## Phase 2 verification

Local verification: seven backend tests passed with SQLite and again with an isolated PostgreSQL 16.2 instance; Alembic upgrade/current and application-factory readiness succeeded on that instance. Three frontend tests passed; ESLint, Prettier, Ruff, mypy and Vite production build passed. PostgreSQL 17 and Docker Compose are configured but the Docker executable is unavailable locally, so the Compose build/startup and CI PostgreSQL 17 job remain to be verified. The local FastAPI test client emits a compatibility deprecation warning; tests pass.
