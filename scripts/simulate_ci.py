"""Run the credential-free release simulation with pinned scanners and local Python environments."""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli-python", required=True, type=Path)
    p.add_argument("--backend-python", required=True, type=Path)
    p.add_argument("--cache", type=Path, help="Optional persistent Trivy database cache")
    args = p.parse_args()
    cli = str(args.cli_python.absolute())
    backend = str(args.backend_python.absolute())
    # No release credentials are needed or passed to the simulation.
    env = {k: v for k, v in os.environ.items() if not k.startswith("SECUREFLOW_")}
    with tempfile.TemporaryDirectory(prefix="secureflow-ci-simulation-") as tmp:
        bundle = Path(tmp) / "bundle"
        cache = args.cache.absolute() if args.cache else Path(tmp) / "cache"
        env["SECUREFLOW_TEST_TRIVY_CACHE"] = str(cache)
        env["SECUREFLOW_LIVE_BUNDLE"] = str(bundle)
        subprocess.run([cli, "-m", "pytest", "-q", "-m", "live", "tests/test_live.py"],
                       cwd=ROOT / "cli", env=env, check=True)
        for name, commit in ((bundle, "a" * 40), (Path(str(bundle) + ".clean"), "b" * 40)):
            subprocess.run([cli, str(ROOT / "scripts/sbom.py"), "generate",
                            "--archive", str(name) + ".tar", "--output", str(name) + ".sbom",
                            "--commit", commit, "--branch", "main"],
                           cwd=ROOT, env=env, check=True)
        subprocess.run([backend, str(ROOT / "scripts/smoke_ingestion.py"), str(bundle), cli],
                       cwd=ROOT, env={**env, "PYTHONPATH": str(ROOT / "backend")}, check=True)
    print("Local CI simulation complete: allowed and denied handoffs verified, no deployment.")


if __name__ == "__main__":
    main()
