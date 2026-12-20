# Synthetic authorized scanner demonstration

The vulnerable directory is **scanner-only**. Never install its dependencies, execute its source, build the Dockerfile, or publish a running service. It intentionally contains outdated dependency metadata and a weak hash pattern. A separate test creates a nonfunctional synthetic secret at runtime (no actual credentials). The clean directory illustrates remediation.

The synthetic image fixture contains only OS/package metadata, not executables. Scanners may report different vulnerability counts as advisory databases change.
