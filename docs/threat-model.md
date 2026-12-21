# Threat model and security assumptions

## Scope

Assets: human sessions, integration tokens, project membership and metadata, scanner evidence and SBOMs, policy/exception history, gate decisions, audit records, source and release candidate integrity. Actors: administrators, project-member analysts/developers/auditors, scoped automation and untrusted callers. Operator, CI runner and deployment system are separate trust boundaries.

```mermaid
flowchart LR
    U["Human browser"] -->|Session cookie, CSRF, Origin| A["Authorization boundary"]
    I["CI integration"] -->|Project scoped bearer| A
    X["Untrusted scanner output"] --> I
    A --> P["Project authorization"]
    P --> V["Evidence validation and policy"]
    V --> D[("Database / audit")]
    V --> G["Bounded gate result"]
    G --> C["Trusted CI must enforce"]
```

| Threat | Implemented defense | Residual risk |
| --- | --- | --- |
| Stolen password or session | Argon2id, login throttling, opaque revocable sessions, strict cookies, CSRF/origin checks | No SSO/MFA; compromised endpoint may act as user |
| Cross-project reads/writes | Role/membership checks, scoped tokens, generic unauthorized project responses, server-side identifier binding | Admin is trusted; already-running human requests may finish after revocation |
| Token theft or replay | Hashes at rest, expiry/revocation, scopes, project locks, archive revokes old tokens | A stolen active token can perform its authorized operations |
| Forged or malformed evidence | Bounded JSON, hashes, counts, schema validation, normalized metadata and release identity checks | Authorized malicious collector can forge internally consistent reports |
| Secret or source disclosure | Allowlisted scanner output, no raw source/secret fields, no-store API and audit metadata | Allowed metadata may still contain sensitive identifiers |
| Scanner exploitation | Pinned tools, shell-free arguments, timeouts, symlink checks, credential-free isolated runners | No full sandbox; unresolved scanner dependency advisories |
| Policy manipulation or exception abuse | Admin-only changes, expected versions, bounded scoped exceptions, non-waivable hard blocks, audit | Trusted admins can change allowed thresholds; governance needed |
| Gate bypass / TOCTOU | Strict nonzero handling, expiry, independent archive rehash and exact candidate binding | External deployment must enforce gate and reevaluate; no signed attestation |
| Browser injection, resource exhaustion | Text-rendering React, CSP, request limits, timeouts, rate-limited login | No independent pentest, per-route DDoS mitigation or load assurance |
| Host or DB compromise | Internal network, non-root containers, read-only application filesystems, least privilege | Operator controls backups, credentials, TLS, monitoring and host security |

Security claims apply to the implemented prototype, not every deployment. See [security hardening](security-hardening.md) for six reported Semgrep dependency advisories and scope of tests. Do not run deliberately vulnerable fixtures or scanners on a privileged host. Do not submit real secrets. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
