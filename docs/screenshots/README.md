# SecureFlow walkthrough — actual application captures

These images document the running React UI and FastAPI application, not mockups. A temporary migrated SQLite database was seeded through the real authenticated HTTP API with three **synthetic scanner report fixtures** (clean, high severity, mixed findings), sample CycloneDX/SPDX reports and an expiring test exception. An ephemeral demo administrator and integration token were generated for the session; no credentials or real customer data are included. SQLite was used to capture functional screens; PostgreSQL integration is separately tested in CI.

| Screen | What to inspect |
| --- | --- |
| [Projects](projects.jpg) | Project registry with synthetic environment and context |
| [Dashboard](dashboard.jpg) | Real overview aggregations, scanner and release decision observations |
| [Scan history](scan-history.jpg) | Three ingested scan runs, status, counts, commit labels |
| [Vulnerabilities](vulnerabilities.jpg) | Normalized findings and severity filters |
| [Finding detail](finding-detail.jpg) | Persisted finding metadata and detail panel |
| [Risk assessments](risk-assessments.jpg) | Contextual risk snapshot history |
| [Blocked gate](gate-blocked.jpg) | Actual server BLOCK decision and non-waivable reasons |
| [Approved gate](gate-approved.jpg) | Actual server PASS decision for the clean synthetic report; historical decision, not live release approval |
| [Policies](policies.jpg) | Versioned development policy, limits and hard blocks |
| [Exceptions](exceptions.jpg) | Scan/finding/environment/policy-scoped test exception |
| [SBOM](sbom.jpg) | Inventory metadata, package and finding matches |
| [Audit log](audit-log.jpg) | Project-scoped operation records |

## CI evidence

[GitHub Actions output capture](ci-output.jpg) presents selected actual log lines from run [50822043131](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/actions/runs/50822043131), job [scanners / verification](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/actions/runs/50822043131/job/156846810336). This is a screenshot of the retrieved log excerpts rendered as text, **not a screenshot of the GitHub website**. That CI run involved real scanner execution and actual policy evaluation of isolated clean/vulnerable fixtures; the UI captures above use synthetic report payloads. No production deployment took place.

![GitHub Actions output excerpts](ci-output.jpg)
