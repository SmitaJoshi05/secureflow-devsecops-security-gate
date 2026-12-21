import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from scripts import ci_gate


class GateAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bundle = Path(self.tmp.name) / "evidence"
        self.archive = Path(self.tmp.name) / "image.tar"
        self.archive.write_bytes(b"test archive")
        self.digest = ci_gate.archive_digest(self.archive)
        self.commit = "a" * 40
        self.project = str(uuid4())
        self.scan = str(uuid4())
        self.token = "sfci_" + "a" * 43
        self.env = {
            "SECUREFLOW_TOKEN": self.token,
            "SECUREFLOW_PROJECT_ID": self.project,
            "SECUREFLOW_URL": "https://example.test",
        }
        self.manifest = {
            "status": "complete", "commit_sha": self.commit, "branch": "main",
            "image_reference": None, "archive_sha256": self.digest,
        }
        self.submission = {"status": "complete", "scan_id": self.scan}
        self.decision = {
            "id": str(uuid4()), "scan_id": self.scan, "project_id": self.project,
            "decision": "PASS", "policy_version": 0,
            "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            "release": {"environment": "production", "commit_sha": self.commit,
                        "branch": "main", "image_reference": None, "archive_sha256": self.digest},
            "reasons": [{"sensitive": self.token}],
        }

    def evaluate(self, responses, **changes):
        args = {
            "bundle": self.bundle, "archive": self.archive, "commit": self.commit,
            "branch": "main", "environment": "production", "env": self.env,
        }
        args.update(changes)
        with patch.object(ci_gate, "invoke", side_effect=responses) as invoke:
            result = ci_gate.evaluate(**args)
        self.assertNotIn(self.token, json.dumps(result))
        return result, invoke

    def test_pass_only_and_no_secret_in_report_stage(self):
        (rc, result), invoke = self.evaluate([
            (0, self.manifest), (0, self.submission), (0, self.decision),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(result["decision"], "PASS")
        self.assertEqual(result["archive_sha256"], self.digest)
        self.assertNotIn("reasons", result)
        self.assertNotIn("SECUREFLOW_TOKEN", invoke.call_args_list[0].args[1])
        self.assertIn("--fail-on-warn", invoke.call_args_list[2].args[0])
        self.assertIn(self.digest, invoke.call_args_list[2].args[0])
        self.assertIn(self.scan, invoke.call_args_list[2].args[0])

    def test_warn_and_block_fail(self):
        for outcome in ("WARN", "BLOCK"):
            with self.subTest(outcome=outcome):
                (rc, result), _ = self.evaluate([
                    (0, self.manifest), (0, self.submission),
                    (2, {**self.decision, "decision": outcome}),
                ])
                self.assertEqual((rc, result["decision"]), (2, outcome))

    def test_incomplete_scan_does_not_submit(self):
        (rc, result), invoke = self.evaluate([(3, {**self.manifest, "status": "error"})])
        self.assertEqual((rc, result["stage"]), (3, "evidence"))
        self.assertEqual(invoke.call_count, 1)

    def test_changed_archive_or_commit_does_not_submit(self):
        for key, value in (("archive_sha256", "0" * 64), ("commit_sha", "b" * 40),
                           ("branch", "other"), ("image_reference", "unexpected")):
            with self.subTest(key=key):
                (rc, result), invoke = self.evaluate([(0, {**self.manifest, key: value})])
                self.assertEqual((rc, result["stage"]), (3, "evidence"))
                self.assertEqual(invoke.call_count, 1)

    def test_missing_token_or_archive_fails_before_cli(self):
        for changes in ({"env": {}}, {"archive": None}, {"commit": "bad"}):
            with self.subTest(changes=changes):
                (rc, _), invoke = self.evaluate([], **changes)
                self.assertEqual(rc, 3)
                invoke.assert_not_called()

    def test_submission_error_never_evaluates(self):
        (rc, result), invoke = self.evaluate([(0, self.manifest), (3, {})])
        self.assertEqual((rc, result["stage"]), (3, "submission"))
        self.assertEqual(invoke.call_count, 2)

    def test_invalid_gate_result_fails_closed(self):
        for decision, code in (
            ({**self.decision, "decision": "WARN"}, 0),
            ({**self.decision, "decision": "PASS"}, 2),
            ({**self.decision, "scan_id": str(uuid4())}, 0),
            ({**self.decision, "project_id": str(uuid4())}, 0),
            ({**self.decision, "release": {}}, 0),
            ({**self.decision, "expires_at": "2020-01-01T00:00:00+00:00"}, 0),
            ({**self.decision, "policy_version": True}, 0),
            ({}, 3),
        ):
            with self.subTest(decision=decision, code=code):
                (rc, report), _ = self.evaluate([
                    (0, self.manifest), (0, self.submission), (code, decision),
                ])
                self.assertEqual((rc, report["decision"]), (3, "ERROR"))

    def test_sbom_required_by_pipeline_fails_before_gate(self):
        with patch.object(ci_gate.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout=json.dumps({"inventories": [{"format": "cyclonedx", "component_count": 5},
                {"format": "spdx", "component_count": 0}]}), stderr="",
        )):
            (rc, report), invoked = self.evaluate([
                (0, self.manifest), (0, self.submission),
            ], sbom_dir=self.bundle)
        self.assertEqual((rc, report["stage"]), (3, "sbom"))
        self.assertEqual(invoked.call_count, 2)

    def test_two_nonempty_inventories_allow_gate_evaluation(self):
        with patch.object(ci_gate.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout=json.dumps({"inventories": [{"format": "cyclonedx", "component_count": 5},
                {"format": "spdx", "component_count": 5}]}), stderr="",
        )):
            (rc, report), invoked = self.evaluate([
                (0, self.manifest), (0, self.submission), (0, self.decision),
            ], sbom_dir=self.bundle)
        self.assertEqual((rc, report["decision"]), (0, "PASS"))
        self.assertEqual(invoked.call_count, 3)
        self.assertEqual(report["sbom_formats"], "cyclonedx, spdx")

    def test_changed_archive_after_submission_never_evaluates(self):
        def invoke(args, env):
            if args[0] == "report":
                return 0, self.manifest
            if args[0] == "submit":
                self.archive.write_bytes(b"changed after submission")
                return 0, self.submission
            self.fail("Gate must not be invoked on changed archive")

        with patch.object(ci_gate, "invoke", side_effect=invoke):
            rc, report = ci_gate.evaluate(
                self.bundle, self.archive, self.commit, "main", "production", self.env
            )
        self.assertEqual((rc, report["stage"]), (3, "gate"))

    def test_changed_archive_during_gate_never_passes(self):
        def invoke(args, env):
            if args[0] == "report":
                return 0, self.manifest
            if args[0] == "submit":
                return 0, self.submission
            self.archive.write_bytes(b"changed during gate")
            return 0, self.decision

        with patch.object(ci_gate, "invoke", side_effect=invoke):
            rc, report = ci_gate.evaluate(
                self.bundle, self.archive, self.commit, "main", "production", self.env
            )
        self.assertEqual((rc, report["decision"]), (3, "ERROR"))

    def test_transport_timeout_fails_closed(self):
        (rc, report), _ = self.evaluate([
            (0, self.manifest), (0, self.submission),
            subprocess.TimeoutExpired("cli", 130),
        ])
        self.assertEqual((rc, report["decision"]), (3, "ERROR"))

    def test_malformed_cli_json_fails_closed(self):
        with patch.object(ci_gate.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout="not-json", stderr=self.token,
        )):
            rc, result = ci_gate.evaluate(
                self.bundle, self.archive, self.commit, "main", "production", self.env,
            )
        self.assertEqual((rc, result["decision"]), (3, "ERROR"))


if __name__ == "__main__":
    unittest.main()
