# Architecture and trust boundaries

SecureFlow separates **collection**, **evidence processing**, **release judgment** and **enforcement**. The backend never runs uploaded code or invokes scanner binaries; the CLI runs pinned external tools on an authorized checkout or archive outside the backend.

```mermaid
flowchart TB
    subgraph Runner["Isolated CI or developer runner"]
      SRC["Source checkout and candidate archive"]
      CLI["SecureFlow CLI"]
      TOOLS["Semgrep / Trivy / Gitleaks / Syft"]
      SRC --> CLI
      CLI --> TOOLS
      TOOLS --> CLI
    end
    subgraph Local["Local application boundary"]
      WEB["React + Nginx"]
      API["FastAPI routes"]
      AUTH["Session / scoped credential / project authorization"]
      NORM["Evidence validation + normalization"]
      RISK["Contextual risk"]
      GATE["Policy / exception / release evaluation"]
      DB[("PostgreSQL")]
      WEB --> API --> AUTH
      AUTH --> NORM --> RISK --> GATE
      AUTH --> DB
      NORM --> DB
      RISK --> DB
      GATE --> DB
    end
    CLI -->|Bounded JSON + bearer| API
    GATE -->|Recorded decision| CLI
    CLI -->|Strict exit code + candidate rehash| HANDOFF["Simulated release handoff"]
```

## Runtime parts

- **Browser:** same-origin requests through Vite (development) or Nginx (Compose). Human sessions are opaque cookies with CSRF and Origin checks on mutations.
- **API:** validates typed request contracts; verifies membership or explicit project-scoped integration permissions; ingests immutable scan/SBOM evidence, exposes filtered reads, creates risk snapshots and policy decisions.
- **Data layer:** SQLAlchemy and Alembic; PostgreSQL is the deployed database. Local automated tests may use SQLite; it does not reproduce PostgreSQL lock semantics.
- **CLI:** shell-free scanner subprocesses with bounded execution, sanitized output and report hash checks. Collection is not gate approval.
- **CI adapter:** verifies independently obtained source and candidate identities, submits evidence, evaluates policy and requires a fresh valid PASS before simulated handoff.

A request crosses a trust boundary at scanner output, even from a credentialed integration. Digests are consistency checks, not proof of provenance. Database snapshots record the factors and current policy version used at evaluation. Browser reads are project scoped. External release targets are outside this architecture.

## Decision sequence

```mermaid
sequenceDiagram
    participant R as Trusted CI runner
    participant A as SecureFlow API
    participant D as PostgreSQL
    R->>R: Collect, sanitize, hash reports and candidate
    R->>A: Submit bundle with scan:submit
    A->>D: Persist scan and unique findings
    R->>A: Submit SBOM with sbom:submit
    A->>D: Persist normalized inventory
    R->>A: Evaluate release with scan:evaluate
    A->>D: Read current policy, context and evidence
    A->>D: Record decision and audit event
    A-->>R: Decision, reasons, identity, expiry
    alt Valid unexpired PASS
      R->>R: Rehash exact candidate and record handoff receipt
    else WARN, BLOCK, error or mismatch
      R->>R: Fail closed
    end
```

Related: [threat model](threat-model.md), [database](database.md), [gate](gate.md), [CI/CD](cicd.md).
