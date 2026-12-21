# Phase 4 — local scanner collection

The CLI executes pinned external tools on an authorized checkout or image. It does not run uploaded code, start containers, deploy anything, upload reports during collection or grant release approval. Use the separate [authenticated submit command](ingestion.md) to upload sanitized evidence.

| Category | Tool | Scope |
| --- | --- | --- |
| SAST | Semgrep 1.190.0 | Bundled local Python rules (or explicit trusted YAML) |
| Dependency vulnerabilities | Trivy 0.77.0 | Supported manifests and lockfiles |
| Secrets | Gitleaks 8.30.1 | Checked-out files, not Git history |
| Configuration | Trivy 0.77.0 | Supported infrastructure and container configuration files |
| Container vulnerabilities | Trivy 0.77.0 | Local image tar or digest-pinned remote OCI image |

## Setup (Linux x86_64; Windows via WSL)

Use Python 3.12 and bash. Run from the repository root. The installer verifies the binary archives against pinned SHA-256 values and creates a separate Semgrep environment. On other POSIX systems install the same trusted scanner versions manually.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r cli/requirements.txt
pip install --no-deps -e ./cli
bash scripts/install_scanners_linux.sh
export PATH="$PWD/.scanner-tools/bin:$PWD/.scanner-tools/semgrep-env/bin:$PATH"
secureflow doctor
```

Trivy requires network access for its vulnerability database and a writable cache outside the target. Remote image scanning additionally requires access to the image registry. Dependency and container analysis use offline package resolution; configuration scanning uses embedded checks. Semgrep uses local rules and disables metrics/version checks. Scanner rules and the vulnerability database are not exhaustive; unsupported files or technologies may yield zero findings.

## Run scans

```bash
mkdir -p .secureflow-runs
secureflow scan --target examples/demo-application/vulnerable \
  --output .secureflow-runs/source-demo
secureflow report .secureflow-runs/source-demo
```

Add a local container archive (no Docker daemon needed for the metadata-only demo):

```bash
python scripts/build_demo_image.py .secureflow-runs/synthetic.tar
secureflow scan --target examples/demo-application/vulnerable \
  --image-archive .secureflow-runs/synthetic.tar \
  --output .secureflow-runs/all-demo
```

The synthetic archive is not a runnable application; it contains package metadata only and exists to exercise real Trivy container analysis. No vulnerable packages are installed. The intentionally unsafe code in the demo is for scanning only; never run or deploy it.

Select categories with repeated `--kind` (e.g. `--kind semgrep:sast --kind gitleaks:secrets`). The optional remote `--image` must contain an immutable SHA-256 digest; use only authorized accessible registries. `--commit` and `--branch` are caller-provided labels, not verified attestations. Use `--cache`, `--timeout` (1–3600 seconds per scan, default 600), `--rules` (trusted local YAML), and `--json` for automation.

## Output and meaning

Every scan has an independent status: complete, missing_tool, unsupported_version, failed, timeout or invalid_report. Findings are not execution errors. CLI exit 0 means all requested reports collected, even if findings exist; exit 3 means collection or verification failed. CLI argument parser errors use its own exit status. No deployment gate decision is made.

New private output directories contain a versioned manifest, each successfully collected sanitized scanner-native JSON report, SHA-256 report hashes and scanner versions. For archive scans the archive SHA-256 is recorded separately from any registry digest. Failed scans carry no report and no finding count. The report command checks the manifest consistency and verifies report hashes; hashes detect corruption but do not authenticate a maliciously rewritten bundle.

The runner avoids shell execution, restricts inherited environment, sets a timeout, rejects symlinks and nonregular files in the target, caps report size, discards stdout/stderr logs and deletes temporary raw reports. Gitleaks secret/match values, source snippets, interpolated Semgrep messages and Trivy configuration code are not retained. Filename, package, rule, description and image metadata can still be sensitive; review reports before sharing. Do not run scanners against untrusted content on a privileged workstation: use a disposable least-privilege runner with a trusted PATH, stable checkout and protected cache. These controls are not a full OS sandbox.

## Test

```bash
pip install -r cli/requirements-dev.txt
cd cli
python -m pytest -q -m 'not live'
python -m pytest -q -m live
```

The live test requires the pinned scanner binaries and a reachable Trivy DB mirror. It verifies five real categories against synthetic fixtures and zero SAST/secret findings on a clean fixture. It generates a disposable synthetic secret only at runtime. The exact vulnerability count can change when database contents change.

Phase 5 implements authenticated API ingestion and normalization; see [ingestion documentation](ingestion.md). [Contextual risk scoring](risk.md) is available; the [release gate](gate.md) can enforce policy via a separate CLI command.
