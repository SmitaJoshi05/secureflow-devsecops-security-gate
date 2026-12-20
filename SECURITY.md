# Security

SecureFlow is an educational prototype under development. Phase 6 implements authentication, project access, local scanner collection, scoped report ingestion and explainable contextual risk scoring; deployment authorization does not exist yet. Uploaded reports are untrusted evidence, not attestations. See [scanner safety and limitations](docs/scanning.md). Run it only in an isolated local development environment.

Never commit credentials, sensitive scanner output or production data. Store local settings in the ignored `.env` file.

Report suspected vulnerabilities privately to the repository maintainer through GitHub private vulnerability reporting if enabled, or by requesting a private contact channel. Do not publish active secrets.
