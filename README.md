# SecureFlow — DevSecOps Security Gate

SecureFlow is an enterprise-inspired DevSecOps security engineering prototype that will normalize multi-scanner findings, evaluate contextual risk and versioned policies, and enforce release-specific deployment gates.

**Status: Phase 13 — security hardening and comprehensive testing.** SecureFlow supports authenticated sessions, project isolation, scoped integration credentials, five scanner categories, authenticated ingestion, normalized findings, contextual risk and versioned policy decisions with CLI exit-code enforcement. The authenticated dashboard presents project-scoped evidence, contextual risk, gate history, policy versions and exceptions. GitHub Actions includes reusable credential-free source scanning, a protected fail-closed backend release-gate workflow, real clean/vulnerable fixture evaluation, and a same-job simulated handoff that independently verifies the exact archive and unexpired decision. A real deployment target and protected environment configuration remain operator responsibilities. See [dashboard guide](docs/dashboard.md) and [CI/CD integration](docs/cicd.md). Syft generates CycloneDX/SPDX inventories, with scan-scoped dependency analysis and an optional mandatory SBOM policy. See [SBOM guide](docs/sbom.md). See the [security hardening and verification report](docs/security-hardening.md) for the threat model, required credential scopes, audit findings and residual limitations. The dashboard now also includes user and integration administration, scoped audit filtering/export, observed finding history, inventory changes, and validated YAML policy previews.

## Start locally (Docker Compose)

Prerequisites: Docker Engine with Docker Compose v2, Git.

```bash
git clone https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate.git
cd secureflow-devsecops-security-gate
git switch develop/secureflow
cp .env.example .env
# Edit .env to use a unique DB_PASSWORD
docker compose up --build
```

Create the first administrator in a separate terminal (the password is prompted interactively):

```bash
docker compose exec backend python -m app.auth.bootstrap --email admin@example.test --name Admin
```

Use your own unique password of at least 15 characters. Open http://localhost:5173 and sign in. API docs: http://localhost:5173/api/docs. If changing the frontend host or port, set `APP_ORIGIN` to the exact browser origin; local HTTP must use loopback. Never expose this configuration to the public internet.

The migration service runs once before the backend starts. The backend and database are internal to Compose; the dashboard is bound to loopback. The persistent database is stored in the named volume. To stop without deleting data, run `docker compose down`.

## Development without containers

Requires Python 3.12, Node 24, and a running local PostgreSQL 17 instance. Create a database and local database user that match the values in `.env`.

```bash
python -m venv .venv
source .venv/bin/activate
cd backend
pip install -r requirements-dev.txt
alembic upgrade head
python -m app.auth.bootstrap --email admin@example.test --name Admin
uvicorn app.main:app --factory --reload
```

In a second terminal:
```bash
cd frontend
npm ci
npm run dev
```

On Windows activate the environment with `.venv\Scripts\activate` (PowerShell: `.venv\Scripts\Activate.ps1`).

## Checks

```bash
cd backend
ruff check app migrations tests
ruff format --check app migrations tests
mypy app
python -m pytest -q
```

By default backend tests use isolated SQLite databases for portable migration/API tests. Set `TEST_DATABASE_URL` to a **dedicated disposable PostgreSQL test database with a name ending in `_test`** to run the same tests against PostgreSQL; tests upgrade and downgrade that database. Never point it at real data.

```bash
cd frontend
npm ci
npm run lint
npm run format:check
npm test
npm run build
```

## Security scanner CLI

See the [scanner setup and usage guide](docs/scanning.md) for pinned scanner installation, demonstrations, test instructions, and report semantics. Collection runs locally rather than inside the backend. See [report ingestion and finding normalization](docs/ingestion.md) to submit and inspect scan history. See [risk prioritization](docs/risk.md) for contextual scores, explanations and assessment APIs. Successful collection, ingestion or assessment is **not** a deployment approval. Use the [release gate](docs/gate.md) to obtain a fresh policy decision and enforce its exit code in CI.

## CI/CD security gate

See [GitHub Actions integration](docs/cicd.md) for the credential-free push/PR checks, protected manual release workflow, environment setup, strict exit codes and audit summary. The protected workflow does not deploy or push an image; it independently verifies identity and expiry before a simulated handoff. The CI/CD guide includes a one-command local simulation after installing prerequisites, with no production credentials.

## Architecture

React/Vite (development) or Nginx (container) → FastAPI → SQLAlchemy → PostgreSQL. Alembic manages schema versions. `/health` checks API liveness; `/ready` checks connectivity and migration heads. Their versioned aliases are `/api/v1/health` and `/api/v1/ready`.

See [foundation notes](docs/foundation.md), [identity and access guide](docs/identity.md), and [security policy](SECURITY.md).

This is a local development configuration, not production deployment guidance. HTTPS, additional defense-in-depth controls, least-privilege production DB roles, dependency security review, and gate controls are required before any production use.
