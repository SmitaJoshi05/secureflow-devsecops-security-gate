# Phase 10 — SBOM and software supply chain security

SecureFlow generates software bills of materials with Syft 1.42.0, pinned to the verified Linux amd64 release checksum. It supports CycloneDX 1.6 JSON and SPDX 2.3 JSON generation; the server also accepts the documented subset of CycloneDX 1.4–1.7 and SPDX 2.2/2.3 package metadata. An SBOM is inventory evidence, not a vulnerability scan or proof of a clean release.

## Generate and submit

Install the scanner CLI as in [scanning.md](scanning.md), then from the repository root on Linux x86_64:

```bash
bash scripts/install_syft_linux.sh .scanner-tools/bin
export PATH="$PWD/.scanner-tools/bin:$PATH"
# Use an authorized checkout without symlinks or a Docker image archive.
COMMIT="$(git rev-parse HEAD)"
BRANCH="$(git branch --show-current)"
python scripts/sbom.py generate --target backend --output /tmp/sf-source-sbom \
  --commit "$COMMIT" --branch "$BRANCH"

# For an image release, use the exact archive scanned by SecureFlow:
python scripts/sbom.py generate --archive /tmp/candidate.tar --output /tmp/sf-image-sbom \
  --commit "$COMMIT" --branch "$BRANCH"
```

Both commands create private directories with `cyclonedx.json`, `spdx.json` and `manifest.json` (source labels, archive hash and document hashes). Output must be a new directory outside the target. The same Syft cataloging execution writes both formats. Do not commit or expose these raw documents; they may contain paths or other metadata. Inventory source and archive must remain stable throughout scanning and cataloging.

Submit after the normal scanner bundle has been accepted, using its **server scan ID**, the same release identity and a project integration token with `scan:submit`:

```bash
# SECUREFLOW_TOKEN is supplied securely via the environment.
python scripts/sbom.py submit --directory /tmp/sf-image-sbom \
  --server "$SECUREFLOW_URL" --project "$PROJECT_ID" --scan "$SCAN_ID" \
  --commit "$COMMIT" --branch "$BRANCH" \
  --archive-sha256 "$(sha256sum /tmp/candidate.tar | cut -d ' ' -f1)"
```

For a source-only scan, use the source directory and omit `--archive-sha256`. The command validates both document hashes and submits each separately. On a partial upload retry the same exact files; the API is idempotent for identical content and rejects replacement of an existing document. Remote registry image SBOM import is available through the API when the digest-pinned reference matches the stored scan; this local generator only supports directories and Docker archives.

## API and persistence

All paths are prefixed by `/api/v1`.

| Method | Endpoint | Permission |
| --- | --- | --- |
| POST | /integrations/projects/{project_id}/scans/{scan_id}/sboms | project integration token, scan:submit |
| GET | /projects/{project_id}/scans/{scan_id}/sboms | authorized human |
| GET | /projects/{project_id}/scans/{scan_id}/sboms/{sbom_id}/components | authorized human |

POST JSON includes `format` (cyclonedx or spdx), base64 `document`, `sha256`, `commit_sha`, `branch`, optional `archive_sha256` and optional `image_reference`. These labels must exactly match the complete persisted scan. Per document: maximum 5 MiB decoded, up to 10,000 catalog entries, strict JSON decoding, bounded metadata, deterministic deduplication by name/version/PURL, merged license labels. The server extracts only allowlisted package metadata; file components, OS metadata (CycloneDX), SPDX document roots, source content and raw documents are not stored. This is not complete standards-schema validation or a signature verification service. Format differences and missing metadata are expected.

Migration 0006 adds immutable inventories and normalized component rows. Each scan may have one document per format, independently recorded with digest, count, time and submitting credential. Identical uploads return 200, first uploads return 201, and different documents for the same scan/format return 409. A missing inventory returns an empty list rather than zero-risk evidence. Component listing has literal `q` name/PURL search, `matched=true`, bounded limit/offset. Unauthorized project or mismatched scan access is denied.

## Inventory dashboard and policy

Open a project, select a scan and choose **Software inventory**. The dashboard displays document format and spec version, received digest/time, unique component totals, versions, PURLs and declared license labels. Matching counts use exact package name and installed version against the scan's normalized Trivy findings: container findings for image releases, dependency findings for source-only releases. These matches are a heuristic, not an independent advisory database, PURL-aware identification, license compliance determination or proof that unmatched packages are safe. Separate ecosystem names can coincide; different labels may fail to match.

An administrator may enable **Require nonempty SBOM evidence** while creating an environment-specific policy version. Existing/default policies keep this optional for backward compatibility. With the option enabled, an absent or empty inventory adds the non-waivable `missing_sbom` BLOCK reason. The gate snapshots available inventory hashes, formats and counts with its decision. It does not waive existing findings or replace the required vulnerability scanners. One nonempty inventory of either supported format satisfies the server option; the protected pipeline independently requires both inventories to be nonempty.

## CI/CD

The credential-free push/PR workflow generates both inventory formats for tracked source and tests real container SBOM ingestion against a disposable API using the synthetic image archive. The protected release workflow generates both documents without the token, then submits them for the same scan/archive before the fresh strict gate evaluation. Any failure blocks the protected workflow. The summary includes the format labels, not the raw SBOM; temporary documents are cleaned up. No real external deployment, attestation, signing or registry push is enabled.

Source and image labels and hashes are client-provided evidence; neither SBOM nor hash is a trusted release attestation. Enforce a fresh gate on trusted runner infrastructure and the exact deployed artifact. See [CI/CD](cicd.md) and [release gate](gate.md).
