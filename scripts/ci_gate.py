"""Fail-closed CI adapter for the SecureFlow CLI. No deployment is performed."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

ENVIRONMENTS = {"development", "testing", "staging", "production"}
MAX_RESPONSE = 65536


def archive_digest(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("Invalid archive")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(args, env):
    """Capture the CLI output; never echo potentially sensitive stderr or JSON."""
    result = subprocess.run(
        [sys.executable, "-m", "secureflow_cli.main", *args],
        env=env, capture_output=True, text=True, timeout=130, check=False,
    )
    if len(result.stdout) > MAX_RESPONSE:
        raise ValueError("Invalid response")
    return result.returncode, json.loads(result.stdout)


def evaluate(bundle, archive, commit, branch, environment, env, sbom_dir=None):
    """Return a minimal allowlisted audit record and exact CI exit code."""
    report = {"decision": "ERROR", "stage": "configuration", "exit_code": 3}
    try:
        if (environment not in ENVIRONMENTS
                or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)
                or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,200}", branch)
                or not re.fullmatch(r"sfci_[A-Za-z0-9_-]{43}", env.get("SECUREFLOW_TOKEN", ""))
                or not env.get("SECUREFLOW_URL")):
            raise ValueError("Invalid CI configuration")
        project = str(UUID(env["SECUREFLOW_PROJECT_ID"]))
        server = env["SECUREFLOW_URL"]
        report["environment"] = environment
        report["commit_sha"] = commit
        report["branch"] = branch
        report["project_id"] = project
        report["stage"] = "evidence"
        # Verify the real archive independently of the scan manifest.
        archive_sha = archive_digest(archive) if archive is not None else None
        if environment in {"staging", "production"} and archive_sha is None:
            raise ValueError("Container archive required")
        if archive_sha is not None:
            report["archive_sha256"] = archive_sha
        # The report verifier validates report hashes and fails on incomplete evidence.
        # It deliberately has no integration credential in its environment.
        read_env = {k: v for k, v in env.items() if k != "SECUREFLOW_TOKEN"}
        rc, manifest = invoke(["report", str(bundle), "--json"], read_env)
        if (rc != 0 or manifest["status"] != "complete"
                or manifest["commit_sha"] != commit or manifest["branch"] != branch
                or manifest["archive_sha256"] != archive_sha
                or manifest.get("image_reference") is not None):
            raise ValueError("Incomplete or mismatched evidence")
        report["stage"] = "submission"
        common = ["--server", server, "--project", project, "--json"]
        rc, submitted = invoke(["submit", str(bundle), *common], env)
        if rc != 0 or submitted["status"] != "complete":
            raise ValueError("Submission failed")
        scan_id = str(UUID(submitted["scan_id"]))
        report["scan_id"] = scan_id
        if sbom_dir is not None:
            report["stage"] = "sbom"
            args = [sys.executable, str(Path(__file__).with_name("sbom.py")), "submit",
                    "--directory", str(sbom_dir), "--server", server, "--project", project,
                    "--scan", scan_id, "--commit", commit, "--branch", branch]
            if archive_sha is not None:
                args += ["--archive-sha256", archive_sha]
            uploaded = subprocess.run(args, env=env, capture_output=True, text=True, timeout=200)
            if len(uploaded.stdout) > MAX_RESPONSE:
                raise ValueError("Invalid SBOM response")
            result = json.loads(uploaded.stdout)
            entries = result["inventories"]
            if (uploaded.returncode != 0 or len(entries) != 2
                    or {item["format"] for item in entries} != {"cyclonedx", "spdx"}
                    or any(type(item["component_count"]) is not int or item["component_count"] <= 0
                           for item in entries)):
                raise ValueError("SBOM submission incomplete")
            report["sbom_formats"] = "cyclonedx, spdx"
        report["stage"] = "gate"
        if archive is not None and archive_digest(archive) != archive_sha:
            raise ValueError("Archive changed before gate")
        args = ["gate", scan_id, *common, "--environment", environment,
                "--commit", commit, "--branch", branch, "--fail-on-warn"]
        if archive_sha is not None:
            args.extend(["--archive-sha256", archive_sha])
        rc, decision = invoke(args, env)
        outcome = decision["decision"]
        if ((rc, outcome) not in {(0, "PASS"), (2, "WARN"), (2, "BLOCK")}
                or str(UUID(decision["scan_id"])) != scan_id
                or str(UUID(decision["project_id"])) != project
                or decision["release"] != {
                    "environment": environment, "commit_sha": commit, "branch": branch,
                    "image_reference": None, "archive_sha256": archive_sha,
                }):
            raise ValueError("Invalid decision")
        decision_id = str(UUID(decision["id"]))
        expires = datetime.fromisoformat(decision["expires_at"])
        if expires.tzinfo is None or (outcome == "PASS" and expires <= datetime.now(UTC)):
            raise ValueError("Expired decision")
        version = decision["policy_version"]
        if type(version) is not int or version < 0:
            raise ValueError("Invalid policy version")
        if archive is not None and archive_digest(archive) != archive_sha:
            raise ValueError("Archive changed during gate")
        report.update(
            decision=outcome, exit_code=rc, stage="evaluated", decision_id=decision_id,
            policy_version=version, expires_at=expires.isoformat(),
        )
        return rc, report
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError):
        # No stderr, server body, token, finding paths, or exception repr in CI output.
        return 3, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sbom-dir", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--branch", required=True)
    parser.add_argument("--environment", required=True, choices=sorted(ENVIRONMENTS))
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    rc, record = evaluate(args.bundle, args.archive, args.commit, args.branch,
                          args.environment, dict(os.environ), args.sbom_dir)
    # A failed report write is also a failed job. Never publish raw scan artifacts.
    args.report.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"SecureFlow gate: {record['decision']} (stage: {record['stage']}, exit: {rc})")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write("## SecureFlow release gate\n\n")
            stream.write(f"**{record['decision']}** — exit {rc}\n\n")
            for key, value in record.items():
                stream.write(f"- {key}: `{value}`\n")
            stream.write("\nHistorical result only. Re-evaluate before actual deployment.\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
