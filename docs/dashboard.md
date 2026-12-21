# Security dashboard — Phase 11

Sign in to the local SecureFlow frontend and open an authorized project. The workspace calls genuine API endpoints; it does not generate demo findings or scores.

## Workspace

- **Overview:** real scan totals, latest scan severity and evidence coverage, contextual risk, historical gate decision counts, and a recent ten-scan observation chart. Different branches, scanner scopes and incomplete scans are not equivalent measurements.
- **Scan history:** server-side branch/commit and status filters and pagination; select a scan to inspect evidence.
- **Findings:** severity/category/search filters; normalized evidence, fingerprint, CVSS, package and remediation version, historical observations of the exact fingerprint on the branch, and the latest persisted assessment's finding-level risk rationale, if available. Missing observations are not proof of remediation.
- **Risk assessments:** persisted contextual assessments, ranked findings and score rationale. Admins and analysts can create new snapshots.
- **Gate decisions:** historical results, triggers, sampled blocking fingerprints, applied exception IDs, release identity, policy snapshot, coverage and expiry. A historical PASS is not a deployment authorization.
- **Security policies:** inspect current and historical versions; administrators may edit the supported flat YAML scalar schema, dry-run the proposed version on the selected scan, and separately activate it with optimistic version checking. Preview uses the stored scan's release labels and current project context, with no exceptions for the proposed version. It does not save a decision or grant approval. General YAML constructs, duplicate/unknown keys and unsupported values are rejected; the server validates the JSON rules again.
- **Exceptions:** an administrator directly approves eligible, scan/policy/environment-scoped threshold exceptions with justification and expiry. Approval actor, time, expiry and revocation are visible; no multi-party approval workflow is implemented.
- **Software inventory:** CycloneDX/SPDX selection, component search, licenses, exact name/version finding matches, and paginated added/removed components against the previous received inventory of the same format, branch and source/container scope. Exact name/version/PURL identity changes are shown as removed/added; this is not package upgrade identification or a guarantee of equivalent build scope. No comparable baseline is displayed explicitly.
- **Audit log:** admins can view global audit events; admins and auditors can view project-scoped records. Exact action/outcome filters and pagination are server-side. The JSON export contains only the currently loaded page, not a comprehensive audit archive.
- **Administration:** admins create users, update eligible user roles/status, configure project metadata and owner/analyst assignments, add/remove members and issue/revoke scoped integration credentials. Credential tokens are displayed once in component state; copy to a CI secret store and dismiss. Administrator removal/demotion remains operator-managed.

All project data remains behind existing session authorization and membership checks. Write operations use CSRF protection. UI role restrictions are presentation controls, not security boundaries. An expired session returns the operator to sign-in. Forms, status announcements, visible focus, semantic tables and responsive navigation provide basic accessibility. Formal assistive-technology and cross-browser testing remain separate work.

## Additional API routes

All routes use the /api/v1 prefix.

- GET /projects/{project_id}/overview: latest evidence and aggregate counts.
- GET /projects/{project_id}/scans/{scan_id}/findings/{finding_id}/history: same-branch exact-fingerprint observations with limit/offset.
- GET /projects/{project_id}/scans/{scan_id}/risk-assessments/{assessment_id}/findings?finding_id=...: optional scoped finding filter.
- POST /projects/{project_id}/gate-policies/{environment}/preview: admin-only, CSRF-protected prospective evaluation; accepts the proposed policy and expected_version, plus scan_id.
- GET /projects/{project_id}/scans/{scan_id}/sboms/{sbom_id}/changes: previous compatible inventory, counts, added/removed selector and pagination.
- GET /audit-events: optional project_id, action, outcome, limit/offset.
- Existing project, user, project-member and credential APIs underpin administration.

The dashboard is a local prototype. External deployment orchestration and trusted evidence attestation remain separate work; see [release gate](gate.md).
