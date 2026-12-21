# Contributing

SecureFlow is a portfolio prototype. Discuss proposed changes with the maintainer before substantial work; no open-source reuse license has been selected.

1. Use a dedicated branch; keep existing commit history and open a focused pull request.
2. Follow the [local setup](README.md#quick-start-docker-compose) and [development instructions](docs/deployment.md#native-development).
3. Preserve project boundaries, scoped authorization, secret redaction and fail-closed release semantics. Never weaken a hard block to make a test pass.
4. Include tests for new behavior, reproducible synthetic fixtures, explicit Alembic revisions for schema changes and updated documentation.
5. Run backend Ruff, mypy and pytest; CLI non-live pytest; script tests; frontend lint, formatting, tests and build. Live scanner tests require the pinned tools and network database access; CI covers PostgreSQL, Compose and scanner verification.
6. In the PR describe motivation, scope, tests actually run, limitations, migrations, dependency changes and compatibility implications. Keep secrets and private scanner output out of commits, logs and screenshots.

See [SECURITY.md](SECURITY.md) for private reporting. Do not use the vulnerable sample application beyond scanning fixtures.
