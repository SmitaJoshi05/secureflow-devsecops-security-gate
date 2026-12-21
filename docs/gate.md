# Phase 7 — versioned deployment policy and release gate

SecureFlow evaluates previously ingested evidence server-side. Each evaluation records a fresh decision, the active policy version and rules, current project criticality/exposure, risk model version, exact expected release identifiers, scanner coverage and reasons. The CLI can enforce the result as a pipeline step; the server does not deploy software.

## Default policy and customization

Policies are scoped to project and registered environment. Version 0 is the immutable built-in policy; administrators can append numbered versions with an expected-version check. No policy exists outside a registered environment. The current highest version governs subsequent evaluations; old decisions retain their policy snapshots.

| Environment | WARN risk >= | BLOCK risk >= | Maximum evidence age | Container required |
| --- | ---: | ---: | ---: | --- |
| development | 65 | 85 | 72h | if release contains an image |
| testing | 60 | 80 | 48h | if release contains an image |
| staging | 50 | 75 | 24h | yes |
| production | 40 | 65 | 24h | yes |

A custom policy can change warning/blocking thresholds, maximum evidence age (1–168 hours), require container scanning in lower environments, and require a nonempty [SBOM inventory](sbom.md) with `require_sbom: true`. Existing and default policies keep SBOM optional. Warning threshold must be less than blocking threshold. The following hard blocks are independent of configuration or exceptions:

- Any missing baseline source scanner (SAST, dependency, configuration or secrets), any selected scanner failure, or missing required container scan.
- A critical scanner-severity finding, detected secret, or unknown scanner severity.
- Missing or mismatched commit/branch or image identity, including missing required image identity; production must match the registered default branch.
- Missing or empty SBOM inventory when required by the current policy.
- Stale scan receipt or client finish timestamp, excessively future timestamps, inconsistent finding count or inactive/unregistered project context.

The rule engine recomputes contextual scores from persisted findings using the current server-side project metadata and Phase 6 model, rather than trusting a stale or caller-selected risk assessment. Scores are per unique finding. The decision risk score is the maximum observed score, including excepted findings. A partial or blocked scan is never treated as safe because its maximum is low.

## Decisions

- **PASS**: no blocking or warning rule triggered.
- **WARN**: no blocking rule triggered, but at least one warning or valid threshold exception applies.
- **BLOCK**: at least one blocking rule triggered.

A threshold exception may waive **only** a noncritical, known-severity, non-secret finding breaching the risk threshold. It is created by an admin for one scan ID, one finding ID, one environment and the current policy version, with a justification and expiration (1–720 hours). It is revocable, never auto-renewed and cannot transfer to a new scan or policy version. There may be at most 100 active exceptions per scan/environment/policy. An applied exception produces WARN, not PASS; all applied exception IDs are recorded, and reason summaries include counts and up to 20 sample fingerprints. Hard blocks are never waivable.

Decisions are historical records, not reusable authorization tokens. PASS/WARN expires at the earliest of 15 minutes from evaluation, evidence expiry or an applied exception expiry. BLOCK expires immediately. Changes to policy, project context or exception revocation require fresh evaluation. The caller must invoke the gate immediately before each deployment; prior decisions are not proof of current authorization.

## API

All routes are prefixed with `/api/v1`; project, scan and finding identifiers must match. Human writes require CSRF and an administrator role; human reads require project membership or admin. Integration evaluation requires a token with scan:evaluate scoped to the project. The evaluation endpoint returns 201 for all recorded decisions, including BLOCK; a transport success is not an authorization decision.

| Method | Path |
| --- | --- |
| GET/POST | /projects/{project_id}/gate-policies/{environment} |
| GET | /projects/{project_id}/gate-policies/{environment}/versions |
| GET/POST | /projects/{project_id}/scans/{scan_id}/gate-exceptions |
| DELETE | /projects/{project_id}/scans/{scan_id}/gate-exceptions/{exception_id} |
| POST | /integrations/projects/{project_id}/scans/{scan_id}/gate-decisions |
| GET | /projects/{project_id}/scans/{scan_id}/gate-decisions |
| GET | /projects/{project_id}/scans/{scan_id}/gate-decisions/{decision_id} |

Policy creation: `{"expected_version":0,"warn_at":60,"block_at":80,"max_age_hours":24,"require_container":true}`.
Exception creation: `{"environment":"development","finding_id":"FINDING_UUID","justification":"Reason documented by reviewer","expires_in_hours":24}`.
Gate request: `{"environment":"development","commit_sha":"40_OR_64_HEX_SHA","branch":"main","image_reference":null,"archive_sha256":null}`.
If the release includes an image, provide the exact expected digest-pinned registry reference or archive SHA-256 (not both). Use a release identifier derived independently from the actual release artefact, not merely copied from scan evidence.

## CLI integration

After scanning and submitting evidence, extract the **server scan ID** from the submit JSON result. Include the release commit and branch in the scan command (ideally obtained from the trusted CI checkout). Use a project-scoped credential with both scan:submit and scan:evaluate for automation. The CLI only uses HTTPS or loopback HTTP and rejects redirects.

```bash
# SECUREFLOW_TOKEN is provided as a protected CI secret.
# SCAN_ID is the server scan UUID from secureflow submit --json.
# COMMIT_SHA and RELEASE_BRANCH identify the checked-out release.
secureflow gate "$SCAN_ID" --server "$SECUREFLOW_URL" --project "$PROJECT_ID" \
  --environment production --commit "$COMMIT_SHA" --branch "$RELEASE_BRANCH" \
  --image "$RELEASE_IMAGE_DIGEST_REF" --fail-on-warn --json
# Run deployment only if the gate exits 0. Do not use continue-on-error.
```

For a source-only development release omit image arguments; for an image archive use `--archive-sha256` instead of `--image`. Exit 0 means PASS or WARN (unless --fail-on-warn); 2 means BLOCK or strict WARN; 3 means invalid/expired response, missing credential, or HTTP/network failure. Argument-parser errors are nonzero too. The CLI checks response binding/decision consistency and expiry. Never ignore nonzero exits; the server does not independently control an external deployment platform.

## Trust boundary and persistence

Migration 0005 adds gate policies, exceptions and decisions. Changes and decisions are audited; decision and audit event commit atomically. Policy changes, exception management and gate evaluation serialize on the project row on PostgreSQL. Downgrade removes gate history only; retain a backup.

Scan content, timestamps, commit/branch and image identifiers are still client-supplied evidence. Matching them and checking report hashes does not cryptographically verify that trusted scanners ran on the actual release. For production, use protected CI runners, immutable image references, independent checkout/release identity verification, short-lived credentials, a separately secured deploy system, attestation and a deployment workflow that cannot bypass the gate. The default policy is illustrative and requires organization-specific review; the dashboard exposes historical decisions and the [Phase 9 CI/CD integration](cicd.md) provides a protected release evaluation workflow. No actual external deployment target is configured.
