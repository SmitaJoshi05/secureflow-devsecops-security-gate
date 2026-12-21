import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secureflow_cli.main import app

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.live
def test_real_scanners(tmp_path: Path) -> None:
    cli = CliRunner()
    doctor = cli.invoke(app, ["doctor", "--json"])
    assert doctor.exit_code == 0, doctor.output
    target = tmp_path / "target"
    shutil.copytree(ROOT / "examples/demo-application/vulnerable", target)
    synthetic = secrets.token_hex(24)
    (target / "synthetic.py").write_text(f'api_key = "{synthetic}"\n')
    archive = tmp_path / "image.tar"
    subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "scripts/build_demo_image.py"), str(archive)], check=True
    )
    cache = Path(os.environ.get("SECUREFLOW_TEST_TRIVY_CACHE", str(tmp_path / "cache")))
    output = tmp_path / "bundle"
    result = cli.invoke(
        app,
        [
            "scan",
            "--target",
            str(target),
            "--output",
            str(output),
            "--cache",
            str(cache),
            "--image-archive",
            str(archive),
            "--commit",
            "a" * 40,
            "--branch",
            "main",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads(result.output)
    assert len(manifest["executions"]) == 5
    for execution in manifest["executions"]:
        assert execution["status"] == "complete"
        assert execution["finding_count"] > 0, execution["kind"]
    assert cli.invoke(app, ["report", str(output)]).exit_code == 0
    for path in output.glob("*.json"):
        assert synthetic not in path.read_text()

    if destination := os.environ.get("SECUREFLOW_LIVE_BUNDLE"):
        shutil.copytree(output, destination)
        shutil.copyfile(archive, destination + ".tar")

    clean = tmp_path / "clean"
    shutil.copytree(ROOT / "examples/demo-application/clean", clean)
    clean_archive = tmp_path / "clean.tar"
    clean_output = tmp_path / "clean-bundle"
    subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(ROOT / "scripts/build_demo_image.py"),
            str(clean_archive),
            "--clean",
        ],
        check=True,
    )
    result = cli.invoke(
        app,
        [
            "scan",
            "--target",
            str(clean),
            "--output",
            str(clean_output),
            "--cache",
            str(cache),
            "--image-archive",
            str(clean_archive),
            "--commit",
            "b" * 40,
            "--branch",
            "main",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    clean_manifest = json.loads(result.output)
    assert len(clean_manifest["executions"]) == 5
    assert all(
        e["finding_count"] == 0 and e["status"] == "complete" for e in clean_manifest["executions"]
    ), clean_manifest
    assert cli.invoke(app, ["report", str(clean_output)]).exit_code == 0
    if destination := os.environ.get("SECUREFLOW_LIVE_BUNDLE"):
        shutil.copytree(clean_output, destination + ".clean")
        shutil.copyfile(clean_archive, destination + ".clean.tar")
