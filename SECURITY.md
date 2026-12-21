# Security

SecureFlow is an educational prototype under development. Phase 9 includes authentication, project access, scanner collection, scoped ingestion, contextual risk scoring and a fail-closed release gate. The protected [CI release gate](docs/cicd.md) fails on WARN, BLOCK and errors; actual external deployment must enforce fresh CLI results; evidence is not a trusted attestation. Uploaded reports are untrusted evidence, not attestations. See [scanner safety and limitations](docs/scanning.md). Run it only in an isolated local development environment.

Never commit credentials, sensitive scanner output or production data. Store local settings in the ignored `.env` file.

Report suspected vulnerabilities privately to the repository maintainer through GitHub private vulnerability reporting if enabled, or by requesting a private contact channel. Do not publish active secrets.
