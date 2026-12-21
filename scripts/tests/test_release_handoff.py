import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from scripts import ci_gate, release_handoff


class ReleaseHandoffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.archive = Path(tmp.name) / "candidate.tar"
        self.archive.write_bytes(b"candidate")
        self.report = Path(tmp.name) / "report.json"
        self.receipt = Path(tmp.name) / "receipt.json"
        self.commit = "a" * 40
        self.project = str(uuid4())
        self.now = datetime.now(UTC)
        self.record = {
            "decision": "PASS", "stage": "evaluated", "exit_code": 0,
            "commit_sha": self.commit, "branch": "main", "environment": "production",
            "project_id": self.project, "archive_sha256": ci_gate.archive_digest(self.archive),
            "sbom_formats": "cyclonedx, spdx", "scan_id": str(uuid4()),
            "decision_id": str(uuid4()), "policy_version": 0,
            "expires_at": (self.now + timedelta(minutes=5)).isoformat(),
        }

    def verify(self, **updates):
        self.report.write_text(json.dumps({**self.record, **updates}))
        return release_handoff.verify(self.report, self.archive, self.commit, "main",
                                      "production", self.project, now=self.now)

    def test_real_archive_and_valid_report_permit_simulation(self):
        receipt = self.verify()
        self.assertEqual(receipt["handoff"], "PERMITTED")
        self.assertTrue(receipt["simulation"])
        self.assertEqual(receipt["archive_sha256"], self.record["archive_sha256"])

    def test_denies_failure_warn_block_error_wrong_exit_and_identity(self):
        cases = [
            {"decision": "WARN"}, {"decision": "BLOCK"}, {"decision": "ERROR"},
            {"stage": "gate"}, {"exit_code": 2}, {"exit_code": False},
            {"commit_sha": "b" * 40}, {"branch": "other"}, {"environment": "testing"},
            {"project_id": str(uuid4())}, {"archive_sha256": "0" * 64},
            {"policy_version": True}, {"policy_version": -1}, {"sbom_formats": "cyclonedx"},
            {"scan_id": "invalid"}, {"decision_id": "invalid"},
            {"expires_at": self.now.isoformat()}, {"expires_at": "2035-01-01T00:00:00"},
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises((ValueError, KeyError)):
                self.verify(**case)

    def test_archive_mutation_denied(self):
        self.archive.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.verify()

    def test_invalid_and_oversized_report(self):
        for content in ("", "{not-json}", " " * 65537):
            self.report.write_text(content)
            with self.subTest(size=len(content)), self.assertRaises(ValueError):
                release_handoff.verify(self.report, self.archive, self.commit, "main",
                                       "production", self.project, now=self.now)

    def test_cli_receipt_only_on_pass_and_never_overwrites(self):
        self.verify()
        args = [sys.executable, str(Path(release_handoff.__file__)),
                "--report", str(self.report), "--archive", str(self.archive),
                "--commit", self.commit, "--branch", "main", "--environment", "production",
                "--project", self.project, "--receipt", str(self.receipt)]
        self.report.write_text(json.dumps({**self.record, "decision": "BLOCK"}))
        blocked = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(blocked.returncode, 3)
        self.assertFalse(self.receipt.exists())
        self.verify()
        allowed = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        old = self.receipt.read_bytes()
        replay = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(replay.returncode, 3)
        self.assertEqual(self.receipt.read_bytes(), old)


if __name__ == "__main__":
    unittest.main()
