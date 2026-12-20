# Phase 6 — contextual risk prioritization

SecureFlow distinguishes **normalized scanner severity** from **contextual risk priority**. Assessments are explicit, immutable-by-API snapshots of a previously ingested scan and a registered deployment environment. They do not approve or deny deployments.

## Model version: secureflow-risk-v1

The deterministic heuristic produces a score from 0 to 100:

```text
risk = round_half_up(0.70 * technical
                   + 0.15 * criticality
                   + 0.10 * exposure
                   + 0.05 * environment)
```

All factors are scaled 0–100. Technical risk is the larger of the reported CVSS score multiplied by 10 and the known scanner-severity anchor. When CVSS is absent, use that severity anchor. If both CVSS and known severity are absent, use a conservative 60-point technical fallback and mark that assessment estimated. A reported CVSS of zero is distinct from missing CVSS. Invalid CVSS values are not accepted. This is SecureFlow's custom prioritization heuristic, not an official CVSS formula or an empirical likelihood model.

| Factor | Values (0–100) |
| --- | --- |
| Severity anchor | info 0, low 25, medium 55, high 80, critical 95 |
| Project criticality | low 25, medium 50, high 75, critical 100 |
| Internet exposure | internal 25, other 75, internet-facing 100 |
| Environment | development 25, testing 50, staging 75, production 100 |

| Score | Risk level |
| --- | --- |
| 85–100 | critical |
| 65–84 | high |
| 40–64 | medium |
| 15–39 | low |
| 0–14 | info |

For example, a critical finding with reported CVSS 9.8 has a technical score of 98. A medium-criticality, internal development project produces 80/100 (high); a critical, internet-facing production project produces 99/100 (critical). Original severity and CVSS remain unchanged. Scores round only once after adding contributions. Both missing CVSS and unknown scanner severity are flagged with `estimated=true`; a severity-floor adjustment is separately explained.

The weights and thresholds are design defaults, not calibrated statistical predictions. Project criticality represents asset impact at project granularity. Per-asset context, exploit availability, EPSS, active exploitation, reachability, compensating controls and business loss estimates are not inferred from absent data. These may be added as separately verified future inputs.

## API

All routes below use prefix `/api/v1`, and the scan and project must match:

| Method | Path | Authorization |
| --- | --- | --- |
| POST | /projects/{project_id}/scans/{scan_id}/risk-assessments | admin or project-member analyst, session + CSRF |
| POST | /integrations/projects/{project_id}/scans/{scan_id}/risk-assessments | project-scoped credential with scan:evaluate |
| GET | /projects/{project_id}/scans/{scan_id}/risk-assessments | authorized project member or administrator |
| GET | /projects/{project_id}/scans/{scan_id}/risk-assessments/{assessment_id} | authorized project member or administrator |
| GET | /projects/{project_id}/scans/{scan_id}/risk-assessments/{assessment_id}/findings | authorized project member or administrator |

POST body: `{"environment":"development"}`. The caller must choose a registered environment explicitly; the server obtains criticality/exposure from project metadata. Clients cannot supply their own score or override impact factors. The integration credential must possess the separate scan:evaluate scope, not merely scan:submit. Use HTTPS for nonlocal deployments and set the token through a protected CI environment variable. The environment is a caller-selected scenario, not an attestation of what was deployed.

```bash
curl --fail-with-body -X POST \
  "$SECUREFLOW_URL/api/v1/integrations/projects/$PROJECT_ID/scans/$SCAN_ID/risk-assessments" \
  -H "Authorization: Bearer $SECUREFLOW_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"environment":"development"}'
```

The first request returns 201. The same scan, model version, context and environment returns the existing assessment (200), including concurrent retries. A change in context or environment creates a different snapshot. Historical context is not silently recalculated. Archived projects cannot create assessments. Read routes support limit/offset pagination; findings are sorted by risk descending and fingerprint as a deterministic tie-break.

## Evidence and aggregate risk

The assessment retains separate counts by original severity and contextual risk level, the number of estimated findings, and all five scanner categories with their collection status. The aggregate score is the maximum unique finding score (not an average that can hide a severe issue). Duplicate occurrence counts do not inflate risk.

- `collected`: all four baseline source categories completed and no selected scanner failed. Container status is tracked separately, including not_requested.
- `limited`: a successful but selectively collected scan omitted one or more baseline source categories.
- `partial`: at least one selected scanner failed or the scan was marked error.

If findings exist, the score summarizes **observed** risks only, regardless of evidence state. If none exist and coverage is limited or partial, risk score is null and level unknown. A collected scan with zero findings reports score 0 and level none; it is not proof that the target is secure or eligible for release. A missing container report is not treated as complete container evidence.

## Persistence

Migration 0004 adds `risk_assessments` and `finding_risks`. Each assessment stores context, model version, score, coverage and count summaries; each finding risk stores factor values, weights, contributions, reported CVSS, technical basis and the unrounded total. Assessment, individual scores and audit event are written atomically. Previous scan data are unchanged; downgrade removes assessment history only. Reassess when context changes, and bump the model version when scoring rules change.

The engine trusts only persisted normalized evidence, but that evidence still originates from an integration client and is not an authenticated attestation. The [dashboard](dashboard.md) presents persisted risk assessments and ranked findings. Policy rules, exceptions and deployment gate decisions now use this model in [Phase 7](gate.md). The gate recalculates scores using current context.
