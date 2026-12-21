"""Verify a fresh PASS and exact local candidate before a simulated release handoff.

A checked receipt is not a deploy command, cryptographic attestation or proof of
server provenance. Use only within the same trusted job that obtained the report.
"""
import argparse
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

try:
    from .ci_gate import ENVIRONMENTS, archive_digest
except ImportError:
    from ci_gate import ENVIRONMENTS, archive_digest

MAX_REPORT = 65536


def verify(report_path, archive, commit, branch, environment, project, now=None):
    if (not report_path.is_file() or report_path.is_symlink()
            or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)
            or not re.fullmatch(r"[a-zA-Z0-9._/-]{1,200}", branch)
            or environment not in ENVIRONMENTS):
        raise ValueError("Invalid handoff configuration")
    with report_path.open("rb") as stream:
        raw = stream.read(MAX_REPORT + 1)
    if not raw or len(raw) > MAX_REPORT:
        raise ValueError("Invalid report length")
    record = json.loads(raw)
    if (not isinstance(record, dict) or record.get("decision") != "PASS"
            or record.get("stage") != "evaluated" or type(record.get("exit_code")) is not int
            or record["exit_code"] != 0
            or record.get("commit_sha") != commit or record.get("branch") != branch
            or record.get("environment") != environment
            or str(UUID(record["project_id"])) != str(UUID(project))
            or record.get("archive_sha256") != archive_digest(archive)
            or record.get("sbom_formats") != "cyclonedx, spdx"
            or type(record.get("policy_version")) is not int or record["policy_version"] < 0):
        raise ValueError("Report does not authorize this candidate")
    expires = datetime.fromisoformat(record["expires_at"])
    if expires.tzinfo is None or expires <= (now or datetime.now(UTC)):
        raise ValueError("Expired decision")
    decision_id = str(UUID(record["decision_id"]))
    scan_id = str(UUID(record["scan_id"]))
    return {"handoff": "PERMITTED", "simulation": True, "decision_id": decision_id,
            "scan_id": scan_id, "commit_sha": commit, "branch": branch,
            "project_id": str(UUID(project)), "environment": environment,
            "archive_sha256": record["archive_sha256"], "expires_at": expires.isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--branch", required=True)
    parser.add_argument("--environment", required=True, choices=sorted(ENVIRONMENTS))
    parser.add_argument("--project", required=True)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.report, args.archive, args.commit, args.branch,
                        args.environment, args.project)
        # Exclusive creation prevents overwriting or reusing any prior receipt.
        with args.receipt.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        print("SecureFlow handoff permitted for this exact archive (simulation; no deployment)")
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        print("SecureFlow handoff denied", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
