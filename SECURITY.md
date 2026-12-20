# Security

SecureFlow is an educational prototype under development. Phase 4 implements authentication, project access and local scanner collection; server ingestion and deployment authorization do not exist yet. See [scanner safety and limitations](docs/scanning.md). Run it only in an isolated local development environment.

Never commit credentials, sensitive scanner output or production data. Store local settings in the ignored `.env` file.

Report suspected vulnerabilities privately to the repository maintainer through GitHub private vulnerability reporting if enabled, or by requesting a private contact channel. Do not publish active secrets.
