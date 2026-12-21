# Phase 12 — GitHub Actions CI/CD and protected release gate

SecureFlow separates routine verification from a credentialed release evaluation. The server still owns policy. A successful collection, upload, test, or HTTP request is not a release approval.

## Pipeline structure

| Workflow | Trigger | Scope | Credentials | Result |
| --- | --- | --- | --- | --- |
| Foundation CI | push and pull_request | backend/frontend checks, Compose and real scanners | disposable local test identities only | regression and scanner collection status |
| Reusable security verification | workflow_call from push/PR CI | CLI, real scanner fixtures and tracked app source | disposable local identities only | collection and simulated PASS/BLOCK/ERROR handoff |
| Protected release gate | workflow_dispatch on main only | exact checked-out backend build context and its Docker archive | protected environment integration credential, submission/evaluation step only | PASS, strict WARN/BLOCK, or ERROR |

Routine CI scans the Git archive of tracked backend and frontend files (SAST, dependencies, configuration and secrets). It deliberately receives no real integration credential and does not publish scanner-native reports. Its real scanner fixture also tests the complete collection-to-API-to-gate flow in an isolated temporary database. The vulnerable fixtures are synthetic scanning inputs, not deployed software.

The same-repository reusable workflow lives at `.github/workflows/security-scan.yml`. The push/PR caller invokes it with no passed or inherited secrets, read-only repository contents, and a GitHub-hosted runner; it only accepts push/pull_request caller events. It expects the SecureFlow repository layout in the caller checkout and is not a generic externally hosted scanner. The tests parse YAML to check the intended workflow boundaries. A malicious change to CI itself cannot be made safe by tests in the same PR; code review and branch/environment protection remain necessary.

The protected workflow independently resolves the checked-out Git SHA, builds the backend image from the tracked backend directory, saves the candidate image to an archive, scans all five categories, verifies the report bundle, submits it with the project-scoped credential, then requests a fresh release-specific evaluation. It independently hashes the actual archive before evaluation and verifies it matches the evidence. The explicit source scope is the backend because that is the candidate image being evaluated; the frontend, other images, CI files and repository history are not covered by that release decision. Gate a separately built frontend image separately before deploying it.

```mermaid
flowchart TD
  A[Trusted main checkout] --> B[Build exact backend archive]
  B --> C[Five security scanner categories]
  C --> D{Verify complete evidence and identity}
  D -->|Invalid or incomplete| X[Fail workflow]
  D -->|Valid| E[Submit to project API]
  E --> F[Fresh server policy evaluation]
  F -->|PASS| G[Rehash exact archive / verify unexpired PASS]
  F -->|WARN or BLOCK or error| X
  G --> H[Simulated handoff receipt; no deployment]
```

## Configure only after the draft PR is merged with approval

1. Deploy a separately secured, HTTPS-accessible SecureFlow instance for authorized integration traffic. **Do not expose the local Compose development stack publicly.** A hosted GitHub runner cannot reach a SecureFlow server on your laptop via localhost. Use isolated trusted infrastructure and choose a runner with appropriate network access.
2. Create a project with default branch `main`, appropriate criticality/exposure and registered environments. Review its policies for your organization. Create a short-lived integration credential for that project with only `scan:submit`, `sbom:submit` and `scan:evaluate` scopes.
3. In GitHub **Settings → Environments**, create `secureflow-release`. Restrict deployment branches to `main`, require trusted reviewer approval where available and prevent unauthorized bypass. Protect `main` and workflow changes via reviews and required CI checks. Never approve or dispatch a release from an untrusted branch. If your plan does not support the required protections, do not configure the credential; use an independently protected runner/process instead. See [GitHub environment documentation](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
4. In that environment, set the following. Do not put them into repository code, command arguments, a PR workflow, or an unrestricted repository secret.

| Name | Type | Value |
| --- | --- | --- |
| SECUREFLOW_TOKEN | Environment secret | newly issued integration credential |
| SECUREFLOW_URL | Environment variable | HTTPS origin of secured SecureFlow API |
| SECUREFLOW_PROJECT_ID | Environment variable | UUID of the authorized project |

5. In Actions, select **SecureFlow protected release gate**, run from `main`, choose a registered SecureFlow environment, and approve the protected environment if required. A missing secret/configuration, failed scanner or unreachable API fails closed. Revoke and rotate the integration credential after use. Workflow dispatch requires the workflow to exist on the default branch.

The workflow runs no release deployment and performs no registry push. The handoff step checks the actual archive digest again against the same-job report, matches the project, commit, branch and environment, requires both SBOMs and an unexpired PASS, and writes an exclusive local simulation receipt. It is not an externally enforced deployment authorization. The repository environment records workflow job activity, not proof of a software deployment. The selected environment is passed to SecureFlow and is independent of the fixed GitHub environment used to protect credentials.

The Phase 10 workflow also generates both CycloneDX and SPDX documents for the exact backend archive before credentials are exposed, submits them for the stored scan, and refuses to evaluate the gate unless both uploads return nonempty inventory counts. See [SBOM guide](sbom.md).

## Enforcement and outputs

| Adapter exit | Meaning | CI behavior |
| --- | --- | --- |
| 0 | PASS with valid, unexpired response matching the exact release | handoff check may run |
| 2 | WARN or BLOCK, including threshold exceptions | fail job; never run handoff |
| 3 | missing credentials, incomplete evidence, inconsistent identity, API/transport errors or invalid/expired decision | fail job; never run handoff |

The release adapter calls the existing CLI, which validates the API response binding and the decision/reason consistency. No `continue-on-error` is used. Invalid/unavailable evidence fails before submission or evaluation. On failure before the adapter starts, a minimal ERROR summary is generated. Only the allowlisted summary (decision, stage, exit code, environment, commit, branch, project UUID, archive hash, scan UUID, decision UUID, policy version, expiry, when available) is retained as a seven-day Actions artifact; the raw bundle, source and archive are not uploaded. The server retains normalized findings and gate details for authorized dashboard access. The local candidate and evidence are removed after the workflow. Repository collaborators with artifact access can see the summary identifiers; use a private repository/environment for sensitive release metadata.

## Tests and operational limitations

```bash
python -m pip install -r cli/requirements-dev.txt
python -m unittest discover -s scripts/tests -v
```

The adapter tests PASS, strict WARN/BLOCK, incomplete or mismatched evidence, missing configuration, submission failure, malformed/expired responses and transport timeout. Routine CI collects real five-category scanner evidence separately for a vulnerable and a clean metadata-only synthetic Docker archive and source fixture. The clean fixture contains a synthetic non-advisory package, so both CycloneDX and SPDX documents are nonempty without introducing a real outdated dependency. The fixtures are not runnable images and the clean result is not evidence that a real application is secure. A temporary loopback API and disposable database issue an ephemeral project token. The actual CLI/HTTP adapter demonstrates:
- Vulnerable fixture: BLOCK (2), no handoff.
- Invalid credential: ERROR (3), no handoff.
- Clean fixture: PASS (0), exact-digest simulated handoff.
- Modified archive after PASS: handoff ERROR (3), no receipt.
- Unit tests independently exercise strict WARN, expiry, mismatched release identity, changed archives, and malformed responses.

### Run the full simulation locally (Linux x86_64)

From the repository root, install pinned scanners and separate Python environments:

```bash
python3 -m venv .venv-cli
.venv-cli/bin/python -m pip install -r cli/requirements-dev.txt
.venv-cli/bin/python -m pip install --no-deps -e cli
python3 -m venv .venv-backend
.venv-backend/bin/python -m pip install -r backend/requirements.txt
bash scripts/install_scanners_linux.sh "$PWD/.scanner-tools"
bash scripts/install_syft_linux.sh "$PWD/.scanner-tools/bin"
export PATH="$PWD/.scanner-tools/bin:$PWD/.scanner-tools/semgrep-env/bin:$PATH"
python3 scripts/simulate_ci.py --cli-python .venv-cli/bin/python \
  --backend-python .venv-backend/bin/python --cache "$PWD/.scanner-tools/trivy-cache"
```

The simulation creates, validates and cleans up both scanner bundles, archives, SBOMs, disposable backend database, token and receipt. It needs scanner/database network access and the pinned dependencies, but no real SecureFlow credentials, Docker daemon or deployed service. No image is executed or pushed. Unit tests can be run without downloading scanners using the CLI environment's Python.

GitHub's reusable workflow documentation: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows. The caller must not supply inherited secrets or use a privileged event.

The protected workflow is a template for a real release gate, not an enabled production deployment service. The actual protected workflow requires an accessible server, configured secret, GitHub environment controls and approved merge. No real release was attempted; simulated handoff is the Phase 12 verification scope. The Docker archive is an exact local candidate identifier, not a registry digest or cryptographic attestation. A subsequent rebuild or different image is not authorized by this result. To connect deployment, keep the exact gated candidate in the same trusted job, independently verify the artifact immediately before use, reevaluate the current policy just before deployment and make the deploy operation conditional on exit 0. Do not rely on historical artifacts for authorization. The runner and supply chain must be secured; pinned action commits and scanner versions do not guarantee trusted evidence. Review dependency and action updates regularly.

See [gate semantics](gate.md), [scanner limitations](scanning.md), and [dashboard](dashboard.md).
