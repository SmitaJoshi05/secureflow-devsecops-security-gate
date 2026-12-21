import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2] / ".github/workflows"


def workflow(name):
    return yaml.load((ROOT / name).read_text(), Loader=yaml.BaseLoader)


class WorkflowBoundaryTests(unittest.TestCase):
    def test_untrusted_workflows_no_release_credentials_or_privileged_events(self):
        ci = workflow("ci.yml")
        reuse = workflow("security-scan.yml")
        self.assertEqual(set(ci["on"]), {"push", "pull_request"})
        self.assertEqual(set(reuse["on"]), {"workflow_call"})
        self.assertEqual(ci["permissions"], {"contents": "read"})
        self.assertEqual(reuse["permissions"], {"contents": "read"})
        caller = ci["jobs"]["scanners"]
        self.assertEqual(caller["uses"], "./.github/workflows/security-scan.yml")
        self.assertNotIn("secrets", caller)
        self.assertEqual(caller["permissions"], {"contents": "read"})
        for name, data in (("ci.yml", ci), ("security-scan.yml", reuse)):
            self.assertNotRegex((ROOT / name).read_text(), r"\$\{\{\s*secrets\.")
            self.assertNotIn("SECUREFLOW_TOKEN", (ROOT / name).read_text())
            for job in data["jobs"].values():
                self.assertNotIn("environment", job)
                self.assertNotIn("continue-on-error", job)
                if "runs-on" in job:
                    self.assertEqual(job["runs-on"], "ubuntu-latest")
                for step in job.get("steps", []):
                    self.assertNotIn("continue-on-error", step)
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertEqual(step["with"]["persist-credentials"], "false")

    def test_protected_gate_requires_main_and_never_passes_secret_to_handoff(self):
        data = workflow("release-gate.yml")
        self.assertEqual(set(data["on"]), {"workflow_dispatch"})
        self.assertEqual(data["permissions"], {"contents": "read"})
        job = data["jobs"]["release-gate"]
        self.assertEqual(job["environment"], "secureflow-release")
        self.assertNotIn("continue-on-error", job)
        steps = job["steps"]
        self.assertIn("refs/heads/main", steps[0]["run"])
        self.assertIn("workflow_dispatch", steps[0]["run"])
        credential_steps = [s for s in steps if "SECUREFLOW_TOKEN" in s.get("env", {})]
        self.assertEqual(len(credential_steps), 1)
        gate = credential_steps[0]
        self.assertEqual(gate["env"]["SECUREFLOW_TOKEN"], "${{ secrets.SECUREFLOW_TOKEN }}")
        self.assertIn("scripts/ci_gate.py", gate["run"])
        self.assertIn("https://*", gate["run"])
        i = steps.index(gate)
        handoff = steps[i + 1]
        self.assertEqual(handoff["if"], "success()")
        self.assertIn("scripts/release_handoff.py", handoff["run"])
        self.assertNotIn("SECUREFLOW_TOKEN", str(handoff))
        self.assertIn("refs/heads/main", handoff["run"])
        for step in steps:
            self.assertNotIn("continue-on-error", step)
            if "uses" in step:
                ref = step["uses"].split("@")[-1]
                self.assertRegex(ref, r"^[0-9a-f]{40}$")
                if step["uses"].startswith("actions/checkout@"):
                    self.assertEqual(step["with"]["persist-credentials"], "false")
                    self.assertEqual(step["with"]["ref"], "${{ github.sha }}")
            self.assertNotIn("docker push", step.get("run", ""))
        publish = next(s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@"))
        self.assertEqual(publish["if"], "always()")
        self.assertEqual(publish["with"]["path"], "${{ runner.temp }}/secureflow-gate-summary.json")


if __name__ == "__main__":
    unittest.main()
