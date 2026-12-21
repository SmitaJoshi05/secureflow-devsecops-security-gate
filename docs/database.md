# Database model

The PostgreSQL schema is managed solely through Alembic revisions in `backend/migrations/versions`. UUIDs identify projects, users, scans and related evidence. The diagram shows principal logical relationships, not every column or constraint.

```mermaid
erDiagram
    USERS ||--o{ USER_SESSIONS : has
    USERS ||--o{ PROJECT_MEMBERS : assigned
    PROJECTS ||--o{ PROJECT_MEMBERS : contains
    PROJECTS ||--o{ INTEGRATION_CREDENTIALS : scopes
    PROJECTS ||--o{ SCAN_RUNS : owns
    INTEGRATION_CREDENTIALS ||--o{ SCAN_RUNS : submits
    SCAN_RUNS ||--o{ FINDINGS : normalizes
    SCAN_RUNS ||--o{ RISK_ASSESSMENTS : evaluated
    RISK_ASSESSMENTS ||--o{ FINDING_RISKS : ranks
    FINDINGS ||--o{ FINDING_RISKS : scored
    PROJECTS ||--o{ GATE_POLICIES : versions
    SCAN_RUNS ||--o{ GATE_DECISIONS : evaluated
    SCAN_RUNS ||--o{ GATE_EXCEPTIONS : scopes
    FINDINGS ||--o{ GATE_EXCEPTIONS : references
    SCAN_RUNS ||--o{ SBOMS : inventories
    SBOMS ||--o{ SBOM_COMPONENTS : enumerates
    PROJECTS |o--o{ AUDIT_EVENTS : contextualizes
```

| Table group | Purpose |
| --- | --- |
| users, user_sessions, login_throttles | Password hashes, revocable hashed sessions and account/address throttle state |
| projects, project_members, integration_credentials | Project context, authorized membership and expiring hashed machine credentials |
| scan_runs, findings | Source/image identity, execution status, normalized unique finding and occurrence metadata |
| risk_assessments, finding_risks | Context-versioned immutable assessments and score rationale |
| gate_policies, gate_exceptions, gate_decisions | Environment policy versions, bounded exceptions, recorded reasons and expiry |
| sboms, sbom_components | Immutable inventory per scan/format, normalized packages, licenses and finding matches |
| audit_events | Security-relevant operation metadata; project association where applicable |

Unique constraints protect policy versions, scan replay identity, normalized evidence and assessment context. Foreign keys scope relational references; audit actor/project IDs are logical associations, not foreign keys. Additional application authorization is necessary. Policy versions, exceptions and integration writes serialize with PostgreSQL project row locks. A policy snapshot is stored with a decision, including default version zero (which is not a persisted policy row).

Migration sequence: 0001 projects, 0002 identity/access, 0003 scans, 0004 risk, 0005 gate and 0006 SBOM. Run `alembic upgrade head` from backend with configured database credentials. The Compose migration service does this before startup. Make backups before changing schema; do not downgrade production data. The SQLite test DB is disposable, not the operational deployment database.
