# Phase 5 — report ingestion and normalization

## Submit a completed or partial scan

Start the stack and create a project using the administrator account. Issue an expiring, project-scoped integration credential with only `scan:submit` as described in [identity](identity.md). The credential is shown once. Use a CI secret or a hidden prompt rather than a literal token in a command.

```bash
read -rs -p "Integration token: " SECUREFLOW_TOKEN
echo
export SECUREFLOW_TOKEN
secureflow submit .secureflow-runs/all-demo \
  --server http://localhost:5173 --project YOUR_PROJECT_UUID --json
unset SECUREFLOW_TOKEN
```

The command uses HTTPS for non-loopback servers, verifies TLS with the system trust store, rejects redirects, and disables implicit HTTP proxies. Authentication is by Bearer credential, not a browser cookie. Uploading is always explicit. It verifies the local bundle first and sends only the existing manifest and sanitized reports. A partial bundle is stored with error status and the CLI exits 3. Exit 0 is evidence collection/storage success, **not** permission to release.

## API

All paths are relative to `/api/v1`.

| Method | Path | Authentication |
| --- | --- | --- |
| POST | /projects/{project_id}/scans | Integration token with scan:submit |
| GET | /projects/{project_id}/scans | Authorized human session |
| GET | /projects/{project_id}/scans/{scan_id} | Authorized human session |
| GET | /projects/{project_id}/scans/{scan_id}/findings | Authorized human session |

The POST envelope uses standard Base64 strings for the exact manifest JSON bytes and each named report JSON file, with a JSON object containing `manifest` and `reports`. This preserves the collector's report-byte SHA-256 hashes. The server independently verifies those hashes, scanner versions, selected categories, declared report counts, exit status, times, and report structure. Rejects duplicate JSON keys and nonfinite JSON constants. The request is limited to 8 MiB, decoded bytes to 6 MiB (including manifest) and 10,000 raw findings; Base64 overhead means the effective transport maximum can be slightly smaller. There is no decompression or archive upload. Larger local bundles remain local; split scans into separate run IDs if appropriate.

Returns 201 for newly stored runs, 200 for byte-identical retries, 409 when the same project/run UUID is used with different evidence, 401 for invalid credentials, 403 for incorrect project or scope, 413 for oversized request bodies, and 422 for malformed or inconsistent evidence. Reads use `limit` (1–100) and `offset` (nonnegative). Unauthorized project reads return 404 to avoid exposing project IDs.

## Data model and normalization

`scan_runs` preserves caller run ID, project, credential ID, commit/branch/image descriptors, hash, independent scanner execution statuses and unique finding counts. `findings` contains one row per fingerprint per run with category, rule/vulnerability ID, normalized severity, target, line, package/version information, fixed version, maximum reported CVSS, and occurrence count. No raw report JSON, secret values, source snippets or arbitrary descriptions are persisted. The audit event records the integration actor and scan ID, not the body or token.

Semgrep ERROR/WARNING/INFO map to high/medium/low; Gitleaks findings are high by conservative default; Trivy severities map directly to critical/high/medium/low/info/unknown. Unknown severity remains unknown. CVSS is preserved separately, not invented. This is normalization, not contextual risk scoring; [Phase 6 assessments](risk.md) build on this evidence.

Fingerprints use SHA-256 over the scanner category, rule ID, target, line, package name and installed version. Duplicate occurrences within the same scan are consolidated with the highest severity and maximum CVSS. Identical fingerprints can recur across scans, retaining history. Different scanner categories are deliberately not conflated (e.g. SCA vs image results). A source line change, target label or dependency version change can alter a fingerprint; cross-tool correlation and lifecycle tracking are future work.

## Trust boundaries

Hash validation detects corruption, not malicious report fabrication. Integration users can submit false evidence; Git commit, image digest, rules hash and dates are caller labels. No release approval is made, no attestation is claimed and no uploaded file is executed. Operators must use trusted CI runners, protect credentials, review evidence, and avoid uploading sensitive path or package metadata. Raw local reports are not stored by the API; retain them under appropriate access/retention policies if needed. The [dashboard](dashboard.md) provides scan history and normalized finding inspection.

The ingestion transaction atomically stores scan, findings and audit event. Identical retries are safe even after ambiguous network errors. Migration 0003 adds the two tables without altering project identity. Downgrading removes scan history; back up before production migrations.
