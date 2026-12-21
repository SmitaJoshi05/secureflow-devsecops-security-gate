"""Generate private Syft SBOM files and submit both to a scan-scoped inventory endpoint."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

VERSION = "1.42.0"
MAX_BYTES = 5 * 1024 * 1024
FORMATS = {"cyclonedx": "cyclonedx.json", "spdx": "spdx.json"}


def digest(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Not a regular file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bounded(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Invalid inventory file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Inventory size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid inventory")
    return raw


def generate(target, archive, output, commit, branch):
    from secureflow_cli.runner import preflight, scanner_env

    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit) or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,255}", branch):
        raise ValueError("Invalid release identity")
    if (target is None) == (archive is None):
        raise ValueError("Select one target")
    if target is not None:
        if target.is_symlink() or output.resolve().is_relative_to(target.resolve()):
            raise ValueError("Output must be outside the target")
        preflight(target)
        source = "dir:" + str(target.resolve())
    else:
        source = "docker-archive:" + str(archive.resolve())
    archive_sha = digest(archive) if archive is not None else None
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="secureflow-syft-") as tmp:
        env = scanner_env(Path(tmp))
        env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
        probe = subprocess.run(["syft", "version"], env=env, cwd=tmp, capture_output=True, text=True, timeout=30)
        if probe.returncode != 0 or not re.search(r"(?m)^Version:\s*" + re.escape(VERSION) + r"\s*$", probe.stdout):
            raise ValueError("Unsupported Syft version")
        # Never print Syft stderr or raw documents. Use one cataloging execution.
        result = subprocess.run(
            ["syft", "scan", source, "-o", f"cyclonedx-json@1.6={output.resolve() / FORMATS['cyclonedx']}",
             "-o", f"spdx-json@2.3={output.resolve() / FORMATS['spdx']}"],
            cwd=tmp, env=env, capture_output=True, timeout=600,
        )
        if result.returncode != 0:
            raise ValueError("Syft failed")
    if archive is not None and digest(archive) != archive_sha:
        raise ValueError("Archive changed during cataloging")
    manifest = {"commit_sha": commit, "branch": branch, "archive_sha256": archive_sha, "documents": {}}
    for kind, name in FORMATS.items():
        raw = bounded(output / name)
        data = json.loads(raw)
        if kind == "cyclonedx" and data.get("bomFormat") != "CycloneDX":
            raise ValueError("Invalid CycloneDX")
        if kind == "spdx" and data.get("spdxVersion") != "SPDX-2.3":
            raise ValueError("Invalid SPDX")
        manifest["documents"][kind] = hashlib.sha256(raw).hexdigest()
        (output / name).chmod(0o600)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (output / "manifest.json").chmod(0o600)
    return manifest


def submit(directory, server, project, scan, token, commit, branch, archive_sha):
    from secureflow_cli.submit import NoRedirect, endpoint

    if not re.fullmatch(r"sfci_[A-Za-z0-9_-]{43}", token):
        raise ValueError("Invalid integration credential")
    base = endpoint(server, UUID(project)).replace("/api/v1/projects/", "/api/v1/integrations/projects/")
    url = base + f"/{UUID(scan)}/sboms"
    manifest = json.loads(bounded(directory / "manifest.json"))
    identity = {"commit_sha": commit, "branch": branch, "archive_sha256": archive_sha}
    if any(manifest.get(key) != value for key, value in identity.items()):
        raise ValueError("Inventory identity mismatch")
    # Check both documents before attempting either upload.
    payloads = []
    for kind, name in FORMATS.items():
        raw = bounded(directory / name)
        sha = hashlib.sha256(raw).hexdigest()
        if manifest["documents"][kind] != sha:
            raise ValueError("Inventory digest mismatch")
        payloads.append({"format": kind, "sha256": sha, **identity,
                         "image_reference": None, "document": base64.b64encode(raw).decode("ascii")})
    reports = []
    for payload in payloads:
        request = Request(url, data=json.dumps(payload).encode(), method="POST",
                          headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=90) as response:
            raw = response.read(65537)
            if response.status not in (200, 201) or len(raw) > 65536:
                raise ValueError("Invalid server response")
        data = json.loads(raw)
        if (str(UUID(data["scan_id"])) != str(UUID(scan)) or data["format"] != payload["format"]
                or data["sha256"] != payload["sha256"] or type(data["component_count"]) is not int
                or data["component_count"] < 0):
            raise ValueError("Invalid inventory response")
        reports.append({"id": str(UUID(data["id"])), "format": data["format"],
                        "component_count": data["component_count"]})
    return {"inventories": reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate")
    source = gen.add_mutually_exclusive_group(required=True)
    source.add_argument("--target", type=Path)
    source.add_argument("--archive", type=Path)
    gen.add_argument("--output", type=Path, required=True)
    upload = commands.add_parser("submit")
    upload.add_argument("--directory", type=Path, required=True)
    upload.add_argument("--server", required=True)
    upload.add_argument("--project", required=True)
    upload.add_argument("--scan", required=True)
    upload.add_argument("--archive-sha256")
    for command in (gen, upload):
        command.add_argument("--commit", required=True)
        command.add_argument("--branch", required=True)
    args = parser.parse_args()
    try:
        if args.command == "generate":
            generate(args.target, args.archive, args.output, args.commit, args.branch)
            print("Syft generated CycloneDX and SPDX inventories")
        else:
            result = submit(args.directory, args.server, args.project, args.scan,
                            os.environ.get("SECUREFLOW_TOKEN", ""), args.commit, args.branch,
                            args.archive_sha256)
            print(json.dumps(result))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
        print("SBOM generation or submission failed; verify configuration, evidence and server.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
