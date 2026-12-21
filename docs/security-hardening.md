# Phase 13 — security hardening and verification

SecureFlow is a portfolio-grade security gate prototype, not a certified production security product or an independently penetration-tested service.

## Review and changes

| Boundary | Control and regression coverage |
| --- | --- |
| Human authentication | Argon2id password hashes, hashed sessions, origin/CSRF checks, strict cookies, login throttling; login and role/status updates lock the user row before session changes. |
| Project isolation | Human membership and roles, explicit integration scopes; PostgreSQL project and credential locks serialize integration writes with credential revocation and archival. Archiving permanently revokes old credentials. |
| Inventory ingestion | Dedicated `sbom:submit` scope; duplicate-key/deeply nested outer JSON rejected with a generic 422; 8 MiB envelope cap (5 MiB decoded inventory maximum); immutable scan/release identity. |
| Scan ingestion | Bounded, digest-checked scanner evidence, normalized paths and allowlisted metadata; duplicate severities retain critical or unknown conservatively rather than hiding uncertainty. |
| Input validation | Reject NUL and lone surrogate text before persistence; reject invalid/multiple Content-Length and cap streamed request bodies. |
| Policy and exceptions | Versioned validated policies, fail-closed missing/error/stale coverage checks, scoped and expiring exceptions, non-waivable critical and unknown findings. Existing gate regression suite exercises decision boundaries. |
| Scanner execution | Shell-free subprocess arguments, timeouts, output limits and local rules; reject top-level symbolic-link targets and archives before resolving them. |
| Container and browser | Non-root application containers, dropped Linux capabilities, read-only root filesystems with bounded temporary filesystems, no-new-privileges; SPA CSP, Permissions-Policy, HSTS for HTTPS configuration. |
| CI/CD | Credential-free source scanning, protected release-gate workflow, exact archive hash and time-bounded decision handoff, no actual production deployment. |

**Migration note:** credentials used to upload inventories must explicitly include `sbom:submit`; scan-only tokens no longer work on inventory routes. Reissue affected credentials with the minimum necessary scopes. Reactivating archived projects requires fresh credentials.

## Dependency audit

Executed against lockfiles using pip-audit's vulnerability advisory service and npm audit. Results are snapshots, not a guarantee of absence:

- Backend Python and CLI Python pinned runtime dependencies: no reported advisories.
- Frontend npm lockfile, including development dependencies: no reported advisories.
- Semgrep's separate scanner environment: six reported advisories. `mcp==1.29.0`: CVE-2026-59951, CVE-2026-116685, CVE-2026-116684, CVE-2026-116686, CVE-2026-115563 (fixed in 1.30.0 or 2.2.0). `wcmatch==8.5.2`: CVE-2026-132276 (fixed in 11.2). Semgrep 1.190.0, the latest available release at audit time, declares `mcp==1.29.0` and `wcmatch~=8.3`. Compatible fixed versions were unavailable. Do not force incompatible pins; monitor upstream and upgrade the scanner and its lockfile together. Run only on isolated disposable runners, without privileged credentials in the scanning job. These advisories are not waived or asserted unreachable.

## Reproduce verification

```sh
cd backend
ruff check app migrations tests
ruff format --check app migrations tests
mypy app
python -m pytest -q
cd ../cli
python -m pytest -q -m 'not live'
# Live tests require the pinned scanner binaries on PATH.
python -m pytest -q -m live
cd ../frontend
npm ci
npm run lint
npm run format:check
npm test
npm run build
npm audit
```

GitHub Actions exercises PostgreSQL, frontend, compose smoke checks, and the real scanner/release simulation. SQLite is suitable for local functional regressions but does not implement PostgreSQL row-lock semantics. Check the current commit's CI run rather than assuming earlier runs apply.

## Residual risks and deployment requirements

- A compromised or malicious authorized collector can forge evidence; report digests establish consistency, not provenance. Trusted isolated runners and protected branches/environments are required; cryptographic attestation is not implemented.
- Existing in-flight human requests may finish after membership or role revocation. Integration write serialization is scoped to project operations, not all human requests.
- Raw source/secret report fields are discarded, but approved metadata fields can still contain sensitive text supplied by an authorized integration. Do not submit sensitive identifiers; restrict access and retention.
- CSP permits inline styles for charts and UI; scripts remain self-only. Configure a trusted HTTPS terminator, production origin, secret management, database backups, centralized monitoring and rate limiting before public exposure. The local compose proxy binds to loopback.
- The scanner dependencies noted above, base image OS packages and externally hosted services require ongoing vulnerability monitoring. No independent penetration test, production load test or real deployment is claimed.
