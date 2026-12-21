# SecureFlow — DevSecOps Security Gate

**Release security decisions backed by scanner evidence, contextual risk and versioned policy.**

SecureFlow is a locally runnable security engineering prototype that turns SAST, dependency, container, configuration and secret scanner reports into auditable deployment decisions. It combines a Python CLI, an authenticated API and a React security workspace to illustrate how security checks become part of a CI/CD release workflow, instead of isolated scanner reports.

**Project status:** Phase 15 — final verification and GitHub delivery. The completed portfolio candidate has passed the full verification workflow and is on `develop/secureflow` awaiting explicit merge approval. See the [final verification report](docs/final-verification.md). This is not a certified production platform or a service that deploys applications.

![SecureFlow project dashboard showing synthetic scan observations and risk](docs/screenshots/dashboard.jpg)

## Problem and objectives

Vulnerability scanners speak different formats, can produce duplicate findings and often run independently from release decisions. Severity alone does not represent business risk, and an incomplete scan must not be mistaken for a clean release. SecureFlow addresses these issues by:

- Collecting five scanner categories on an isolated runner, normalizing their reports and preserving coverage and release identity.
- Prioritizing unique findings with an explainable, contextual risk score.
- Evaluating versioned environment policies and recording bounded, auditable exceptions.
- Blocking incomplete, stale, mismatched or high-risk evidence and requiring a fresh policy decision before release handoff.
- Presenting project-isolated evidence, software inventory and audit history to engineers and reviewers.

## Implemented features

| Capability | Implementation |
| --- | --- |
| Multi-scanner collection | Semgrep SAST; Trivy dependencies, configuration and container; Gitleaks secrets |
| Evidence ingestion | Scoped bearer credentials, digest validation, redaction, deduplication, replay protection |
| Risk prioritization | Deterministic 0–100 score, contextual factors, historical assessment snapshots |
| Policy-as-code | Validated YAML preview in dashboard, versioned per-environment policies, non-waivable hard blocks |
| Release gate | PASS/WARN/BLOCK, finite validity, CI exit codes, release identity checks and simulated handoff |
| Exceptions | Time-limited, policy/scan/finding-scoped threshold exceptions with auditability |
| Supply chain inventory | Syft CycloneDX and SPDX ingestion, package matches, observed component changes |
| Access & dashboard | Argon2id, revocable sessions, RBAC, project membership, filtered findings, policy history and audit export |
| CI & infrastructure | GitHub Actions, PostgreSQL migrations, non-root Docker services, restricted proxy |

## Technology stack

| Layer | Technology |
| --- | --- |
| API and database | Python 3.12, FastAPI, Pydantic, SQLAlchemy, PostgreSQL 17, Alembic |
| UI | React, TypeScript, Vite, Tailwind CSS, Lucide, Nginx |
| CLI | Python, Typer; Semgrep, Trivy, Gitleaks, Syft |
| Quality | pytest, Ruff, mypy, Vitest, React Testing Library, ESLint, Prettier |
| DevSecOps | Docker Compose, GitHub Actions, digest-bound evidence and CI gate adapter |

## System architecture

```mermaid
flowchart LR
    A["Authorized checkout / image"] --> B["CLI and scanners"]
    B --> C["Sanitized evidence + SBOM"]
    C -->|Scoped bearer| D["FastAPI"]
    E["React workspace"] -->|Session + CSRF| F["Nginx"]
    F --> D
    D --> G["Normalization and risk"]
    G --> H["Versioned gate policies"]
    H --> I["PostgreSQL + audit history"]
    D --> I
    H --> J["PASS / WARN / BLOCK"]
    J --> K["CI exit-code enforcement"]
    K -->|Fresh PASS only| L["Verified simulated handoff"]
```

See [architecture and data flow](docs/architecture.md), [database model](docs/database.md) and [threat model](docs/threat-model.md) for deeper diagrams and trust boundaries.

## CI/CD release lifecycle

```mermaid
flowchart TD
    A["Trusted release checkout"] --> B["Collect reports and SBOM"]
    B --> C["Submit exact candidate identity"]
    C --> D["Evaluate current policy"]
    D --> E{"Valid, unexpired PASS?"}
    E -->|Yes| F["Independently verify archive digest"]
    F --> G["Simulated handoff receipt"]
    E -->|No| H["Fail closed; no handoff"]
    F -->|Mismatch| H
```

Credential-free push/PR CI exercises the actual scanner integrations against synthetic clean and vulnerable fixtures. The protected manual release workflow is a template, not a live deployment. See [CI/CD integration](docs/cicd.md).

## Risk scoring and policy

The contextual model uses:
```text
risk = round_half_up(0.70 * technical + 0.15 * criticality
                  + 0.10 * exposure + 0.05 * environment)
```
Technical risk uses the larger of available CVSS × 10 and the severity anchor. Missing inputs are treated conservatively; coverage is reported separately. The aggregate uses the maximum unique finding score rather than averaging away severe issues. This is a custom prioritization heuristic, not a statistical prediction. See [risk model](docs/risk.md).

Default policy thresholds:

| Environment | Warn at | Block at | Max age |
| --- | ---: | ---: | ---: |
| development | 65 | 85 | 72 h |
| testing | 60 | 80 | 48 h |
| staging | 50 | 75 | 24 h |
| production | 40 | 65 | 24 h |

Example flat YAML policy (dashboard editor):

```yaml
warn_at: 60
block_at: 80
max_age_hours: 24
require_container: true
require_sbom: true
```

Example policy API body (new development policy; change expected version when updating):

```json
{"expected_version":0,"warn_at":60,"block_at":80,"max_age_hours":24,"require_container":true,"require_sbom":true}
```

Critical severity, detected secrets, unknown severity, incomplete evidence, stale evidence and mismatched release identity cannot be waived. A valid threshold exception results in WARN, not PASS. See [policy engine](docs/gate.md) for the decision rules, exceptions, request examples and CLI enforcement.

## Repository structure

```text
backend/                 FastAPI, domain models, risk/gate logic, migrations, tests
cli/                     Scanner collection, report validation, ingestion and gate CLI
frontend/                React authenticated dashboard and Nginx proxy
scripts/                 Scanner installers, CI adapter, SBOM and simulation
examples/demo-application/  Scanner-only clean and vulnerable fixtures
docs/                    Technical guides and screenshot gallery
.github/workflows/        CI, reusable scan workflow and protected release gate
docker-compose.yml       Local PostgreSQL, migrations, backend and frontend
.env.example             Local configuration template
```

## Quick start (Docker Compose)

Prerequisites: Docker Engine with Compose v2 and Git.

```bash
git clone https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate.git
cd secureflow-devsecops-security-gate
# Before the approved merge only; after merge remain on main.
git switch develop/secureflow
cp .env.example .env
# Edit .env to use a unique DB_PASSWORD.
docker compose up --build -d
docker compose exec backend python -m app.auth.bootstrap --email admin@example.test --name Admin
```

Enter a unique password of at least 15 characters when prompted. Open http://localhost:5173, sign in and register a project. OpenAPI docs: http://localhost:5173/api/docs. The migration service runs before the backend. The database and API are internal, frontend listens on loopback, and database data persists in a named volume. Stop with `docker compose down` (without `-v` to retain data).

### Configuration

| Variable | Purpose / local default |
| --- | --- |
| DB_USER / DB_NAME | PostgreSQL user and database, `secureflow` |
| DB_PASSWORD | Required unique secret, no production default |
| DB_HOST / DB_PORT | `localhost` / `5432` outside Compose; Compose sets host to db |
| WEB_PORT | Local frontend port, `5173` |
| APP_ORIGIN | Exact browser origin, `http://localhost:5173`; HTTPS for nonlocal |
| SESSION_HOURS | Session lifetime, 8 (1–24) |
| SECUREFLOW_TOKEN | Short-lived integration token; CI secret or local process env, never committed |
| API_PROXY_TARGET | Optional Vite development API target, defaults to `http://127.0.0.1:8000` |

See [deployment and operations](docs/deployment.md) for non-container setup, security configuration and troubleshooting.

## CLI and demonstrations

Install the scanner CLI and pinned tools on Linux x86_64 (Windows users can use WSL):

```bash
python3 -m venv .venv-cli
source .venv-cli/bin/activate
pip install -r cli/requirements.txt
pip install --no-deps -e ./cli
bash scripts/install_scanners_linux.sh
bash scripts/install_syft_linux.sh "$PWD/.scanner-tools/bin"
export PATH="$PWD/.scanner-tools/bin:$PWD/.scanner-tools/semgrep-env/bin:$PATH"
secureflow doctor
mkdir -p .secureflow-runs
secureflow scan --target examples/demo-application/vulnerable --output .secureflow-runs/source-demo
secureflow report .secureflow-runs/source-demo
```

The vulnerable fixture is for scanning, never execution. These commands collect evidence; they do **not** authorize release. To submit, issue a short-lived project credential in the UI; grant only necessary `scan:submit`, `scan:evaluate`, `sbom:submit` scopes. Use [ingestion](docs/ingestion.md) and [gate CLI](docs/gate.md) examples. For the complete clean PASS / vulnerable BLOCK, invalid credential and changed-archive simulation, follow [CI/CD local simulation](docs/cicd.md#run-the-full-simulation-locally-linux-x86_64). It needs no production credentials or running deployment target.

## API reference

The API uses `/api/v1`; interactive schemas at `/api/docs`, machine-readable schemas at `/api/openapi.json`. See the [API reference](docs/api.md) for endpoint families, status codes, authentication and examples.

## Screenshots and demo walkthrough

Actual browser captures of the running React/FastAPI application using a disposable SQLite database populated with **synthetic test reports** (not a live customer scan). Gate decisions are the real server evaluations of those fixtures.

| Screen | Screen |
| --- | --- |
| [Projects](docs/screenshots/projects.jpg) | [Scan history](docs/screenshots/scan-history.jpg) |
| [Vulnerabilities](docs/screenshots/vulnerabilities.jpg) | [Finding detail](docs/screenshots/finding-detail.jpg) |
| [Blocked gate](docs/screenshots/gate-blocked.jpg) | [Approved gate (PASS)](docs/screenshots/gate-approved.jpg) |
| [Risk assessments](docs/screenshots/risk-assessments.jpg) | [Security policies](docs/screenshots/policies.jpg) |
| [Exceptions](docs/screenshots/exceptions.jpg) | [SBOM inventory](docs/screenshots/sbom.jpg) |
| [Audit log](docs/screenshots/audit-log.jpg) | [Dashboard](docs/screenshots/dashboard.jpg) |

![Blocked release decision with reasons](docs/screenshots/gate-blocked.jpg)

[Complete gallery and capture context](docs/screenshots/README.md). [GitHub Actions output capture](docs/screenshots/ci-output.jpg) · [Verified GitHub Actions run](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/actions/runs/50822043131).

## Tests and verification

Verified regression baseline: **106 backend, 38 CLI non-live, 20 CI adapter/script, 15 frontend tests (179 local tests)**. PostgreSQL, frontend, Compose smoke and real scanner/release simulation passed in [Actions run 50822043131](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/actions/runs/50822043131) and were repeated on the documented candidate in [run 50847019667](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/actions/runs/50847019667). The latter also passed the live scanner test (180 automated tests including the live test). These are dated results, not an assertion that every future commit passes.

```bash
# Backend, in a Python 3.12 venv
cd backend
pip install -r requirements-dev.txt
ruff check app migrations tests
ruff format --check app migrations tests
mypy app
python -m pytest -q
# CLI (separate venv): pip install -r cli/requirements-dev.txt
# Run from cli/: python -m pytest -q -m 'not live'
# Frontend (Node 24), from frontend/
npm ci
npm run lint
npm run format:check
npm test
npm run build
```

Backend tests default to isolated SQLite. Set `TEST_DATABASE_URL` only to a disposable empty PostgreSQL database whose name ends in `_test` (migrations are upgraded and downgraded). Never target real data. Live scanner tests require pinned tools and Trivy database access. See [security hardening report](docs/security-hardening.md) for controls, dependency audit and residual risk.

## Security, limitations and roadmap

- SecureFlow is an educational portfolio prototype. No independent penetration test, production load test, signed evidence attestation or externally deployed release is claimed.
- Scanners have limited rule and database coverage. A clean scan or PASS is not proof of safety. Authorized collectors can forge evidence; trusted runners and independent release identity checks are essential.
- Six unresolved advisories in Semgrep's transitive dependencies have no compatible fix under the pinned scanner constraints. Keep scanners isolated and monitor upstream.
- Historical decisions are not reusable approval tokens. Apply a fresh strict gate and independently verify the candidate immediately before actual deployment.
- Future improvements: signed evidence attestations, external deployment integration, SSO/MFA, deeper asset context, operational monitoring, retention policies and independent testing.

## Documentation

[Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Database](docs/database.md) · [API](docs/api.md) · [Risk scoring](docs/risk.md) · [Policy engine](docs/gate.md) · [CI/CD](docs/cicd.md) · [Deployment](docs/deployment.md) · [Identity](docs/identity.md) · [Dashboard](docs/dashboard.md) · [SBOM](docs/sbom.md) · [Scanner setup](docs/scanning.md) · [Ingestion](docs/ingestion.md) · [Security hardening](docs/security-hardening.md) · [Final verification](docs/final-verification.md)

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

## License

No open-source license has been selected. The repository does not grant an open-source reuse license. Third-party tools and dependencies retain their respective licenses.
