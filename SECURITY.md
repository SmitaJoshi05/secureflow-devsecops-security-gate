# Security policy

SecureFlow is an educational security engineering prototype intended for isolated local development and trusted CI demonstrations. It is not a production-certified security product. See [threat model](docs/threat-model.md) and [security hardening](docs/security-hardening.md) for implemented controls and known limitations, including outstanding scanner dependency advisories.

## Reporting vulnerabilities

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/SmitaJoshi05/secureflow-devsecops-security-gate/security/advisories/new) if enabled, or request a private contact channel from the repository maintainer without disclosing the sensitive details publicly. Include affected commit/version, the component, minimal safe reproduction, expected and actual results, impact, and suggested mitigation if available. Never include active credentials, private code, real user data, or raw secret scanner output.

Only test systems you own or have explicit authorization to assess. Do not deploy or execute the intentionally vulnerable scanner fixtures. Avoid destructive or denial-of-service testing. There is no promised response SLA or bug bounty.

## Safe operation

Use unique local secrets, short-lived narrowly scoped integration credentials, pinned tools on isolated least-privilege runners, trusted HTTPS for nonlocal access and current dependency reviews. Never commit `.env` or raw scanner reports. Before a real release, require a fresh strict PASS and independently verify the exact candidate; the included CI handoff is simulated, not production deployment.
