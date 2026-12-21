# Phase 8 — security dashboard

Sign in at the local SecureFlow frontend and open an authorized project. The workspace uses the real API and does not generate demo findings or scores.

- **Overview:** total recorded scans; unique findings, severity distribution, scanner coverage, latest risk assessment, and gate decision counts for the latest received scan. Missing evidence is displayed as missing, not as a passing score.
- **Scan history:** server-side branch/commit and status filters and pagination. Select a scan to inspect its metadata and findings.
- **Software inventory:** select a CycloneDX or SPDX inventory, inspect normalized components, licenses, exact name/version finding matches, and filter/package-search. See [SBOM guide](sbom.md).
- **Findings:** normalized evidence by severity, category and literal rule/file/package search. Inspect fingerprints, occurrence counts, CVSS and available remediation versions.
- **Risk assessments:** review persisted contextual assessments, ranked findings and score rationale. Admins and analysts can calculate a new snapshot for a configured environment.
- **Gate decisions:** review historical evaluation outcomes, reasons, policy version, release identity, coverage and expiry. A stored PASS is not an authorization to deploy.
- **Security policies:** view environment-specific rules and version history. Admins can create policy versions; non-waivable protections remain enforced by the backend.
- **Exceptions:** select an eligible finding, create an environment-specific and time-limited exception with justification, and revoke it as an admin. Review expiry and revocation information.
- **Project settings:** authorized admins can update project context and configured deployment environments.

All project data remains behind the existing session authorization and membership checks. Write operations use the existing CSRF mechanism; UI role restrictions are presentation controls, not security boundaries. An expired session returns the operator to sign-in. Evidence counts are scoped to the selected scan, with the overview using the latest received scan; no cross-scan deduplication or trend inference is claimed.

## API additions

- GET `/api/v1/projects/{project_id}/overview`: latest scan and associated aggregate counts, risk and gate history.
- GET project list: optional literal `q` search.
- GET scan list: optional `q` branch/commit search and `status`.
- GET scan findings: optional `q`, `severity` and `category`. Filtering precedes limit/offset pagination.

The dashboard is a local prototype. External CI deployment orchestration and trusted evidence attestation remain separate work. See [release gate](gate.md) for the enforcement boundary.
