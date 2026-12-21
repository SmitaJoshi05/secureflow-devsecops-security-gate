# Local deployment and operational guidance

Use the [README quick start](../README.md#quick-start-docker-compose) on a workstation with Compose v2. Keep `.env` untracked; set a unique DB password and an exact browser origin. The frontend listens on loopback, PostgreSQL and backend stay on the internal Compose network. Run `docker compose ps` and `docker compose logs migrate backend frontend` to troubleshoot without sharing credentials. `docker compose down` stops services and retains the volume. Only use `docker compose down -v` to intentionally delete disposable data.

## Native development

Requires Python 3.12, Node 24 and PostgreSQL 17. Create a local PostgreSQL role/database matching the settings in `.env`, then:

```bash
python3 -m venv .venv-backend
source .venv-backend/bin/activate
cd backend
pip install -r requirements-dev.txt
alembic upgrade head
python -m app.auth.bootstrap --email admin@example.test --name Admin
uvicorn app.main:app --factory --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

Open http://localhost:5173. Vite proxies `/api` to loopback port 8000. If changing ports, coordinate the proxy, browser origin and backend settings. `/api/v1/health` checks liveness and `/api/v1/ready` checks database and migrations. Invalid settings fail startup. For the test suite use only a dedicated disposable PostgreSQL DB ending in `_test`.

## Before any nonlocal deployment

This is an operator checklist, not a production hosting recipe:

- Use trusted TLS termination and exact HTTPS `APP_ORIGIN`; secure proxy and forwarded headers; never expose PostgreSQL or a development server publicly.
- Manage DB and integration secrets outside version control, rotate expired credentials, audit project membership, and use least-privilege DB roles.
- Configure branch protection, protected GitHub environments, approvals and restricted trusted runners. Do not forward credentials into untrusted pull requests.
- Ensure actual deployment independently verifies the exact gated candidate and requires a fresh strict PASS. The included workflow simulates handoff only.
- Set resource quotas, backup/restore, retention, monitoring, access logs and alerting. Review scanner and base-image dependencies and rotate secrets.
- Independently assess, load-test and penetration-test before using real production data.

See [CI/CD](cicd.md), [security model](threat-model.md) and [hardening verification](security-hardening.md).
