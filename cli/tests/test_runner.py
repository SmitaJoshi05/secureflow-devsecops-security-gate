import json
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from secureflow_cli import runner
from secureflow_cli.main import app
from secureflow_cli.models import ScanKind, Status
from secureflow_cli.sanitize import InvalidReport, sanitize


def semgrep_payload(target: Path) -> dict[str, Any]:
    return {
        "version": "1.190.0",
        "errors": [],
        "results": [
            {
                "check_id": "rule",
                "path": str(target / "app.py"),
                "start": {"line": 1, "col": 1},
                "end": {"line": 2, "col": 2},
                "extra": {
                    "severity": "ERROR",
                    "lines": "private-source",
                    "message": "private-source",
                    "metavars": {"secret": "private-source"},
                },
            }
        ],
    }


def test_sanitize_semgrep(tmp_path: Path) -> None:
    clean, count = sanitize(semgrep_payload(tmp_path), ScanKind.SAST, tmp_path)
    assert count == 1
    assert clean["results"][0]["path"] == "app.py"
    assert "private-source" not in json.dumps(clean)


def test_sanitize_gitleaks(tmp_path: Path) -> None:
    clean, count = sanitize(
        [
            {
                "RuleID": "generic",
                "File": "x.py",
                "StartLine": 1,
                "Secret": "private-secret",
                "Match": "private-secret",
                "Author": "private-secret",
                "Fingerprint": "private-secret",
            }
        ],
        ScanKind.SECRETS,
        tmp_path,
    )
    assert count == 1
    assert clean == [{"RuleID": "generic", "File": "x.py", "StartLine": 1}]


def test_sanitize_trivy(tmp_path: Path) -> None:
    payload = {
        "SchemaVersion": 2,
        "ArtifactName": "fixture",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {"ID": "DS001", "CauseMetadata": {"StartLine": 3, "Code": "private-source"}}
                ],
            }
        ],
    }
    clean, count = sanitize(payload, ScanKind.CONFIGURATION, tmp_path)
    assert count == 1 and "private-source" not in json.dumps(clean)


@pytest.mark.parametrize("path", ["../escape", "/outside/root"])
def test_reject_path(tmp_path: Path, path: str) -> None:
    payload = semgrep_payload(tmp_path)
    payload["results"][0]["path"] = path
    with pytest.raises(InvalidReport):
        sanitize(payload, ScanKind.SAST, tmp_path)


@pytest.mark.parametrize("raw", ['{"a":1,"a":2}', '{"a":NaN}', '{"a":'])
def test_invalid_json(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "report.json"
    path.write_text(raw)
    with pytest.raises(ValueError):
        runner.json_read(path)


def test_report_size(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text("12345")
    with pytest.raises(InvalidReport):
        runner.json_read(path, maximum=4)


def test_preflight_symlink(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to("/etc/passwd")
    with pytest.raises(ValueError):
        runner.preflight(tmp_path)


@pytest.mark.parametrize("args", ["nested", "duplicate", "image"])
def test_collection_input(tmp_path: Path, args: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    output = target / "out" if args == "nested" else tmp_path / "bundle"
    kinds = [ScanKind.SAST, ScanKind.SAST] if args == "duplicate" else [ScanKind.SAST]
    with pytest.raises(ValueError):
        runner.collect(
            target,
            output,
            tmp_path / "cache",
            runner.RULES / "semgrep.yaml",
            kinds,
            1,
            "example:latest" if args == "image" else None,
            None,
            None,
            None,
        )
    assert not output.exists()


@pytest.mark.parametrize(
    ("rc", "failure", "expected"),
    [
        (1, None, Status.COMPLETE),
        (0, None, Status.INVALID_REPORT),
        (2, None, Status.FAILED),
        (None, Status.TIMEOUT, Status.TIMEOUT),
    ],
)
def test_execution_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rc: int | None,
    failure: Status | None,
    expected: Status,
) -> None:
    monkeypatch.setattr(runner, "probe", lambda *a: ("/fake", "1.190.0", None))

    def fake_invoke(*args: Any) -> tuple[int | None, Status | None]:
        args[4].write_text(json.dumps(semgrep_payload(tmp_path)))
        return rc, failure

    monkeypatch.setattr(runner, "invoke", fake_invoke)
    result = runner.execute(
        ScanKind.SAST, tmp_path, tmp_path, tmp_path, runner.RULES / "semgrep.yaml", 1
    )
    assert result.status == expected
    assert (result.report_file is not None) == (expected == Status.COMPLETE)


@pytest.mark.parametrize("failure", [Status.MISSING_TOOL, Status.UNSUPPORTED_VERSION])
def test_probe_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Status) -> None:
    monkeypatch.setattr(runner, "probe", lambda *a: (None, None, failure))
    result = runner.execute(
        ScanKind.SECRETS, tmp_path, tmp_path, tmp_path, runner.RULES / "semgrep.yaml", 1
    )
    assert result.status == failure and result.finding_count is None


def test_real_subprocess_timeout(tmp_path: Path) -> None:
    rc, status = runner.invoke(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        tmp_path,
        runner.scanner_env(tmp_path),
        1,
        tmp_path / "raw",
    )
    assert rc is None and status == Status.TIMEOUT


def test_bundle_integrity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "target"
    target.mkdir()
    output = tmp_path / "bundle"
    monkeypatch.setattr(runner, "probe", lambda *a: ("/fake", "8.30.1", None))

    def fake_invoke(*args: Any) -> tuple[int, None]:
        args[4].write_text("[]")
        return 0, None

    monkeypatch.setattr(runner, "invoke", fake_invoke)
    manifest = runner.collect(
        target,
        output,
        tmp_path / "cache",
        runner.RULES / "semgrep.yaml",
        [ScanKind.SECRETS],
        1,
        None,
        None,
        None,
        None,
    )
    assert runner.verify_bundle(output) == manifest
    assert CliRunner().invoke(app, ["report", str(output)]).exit_code == 0
    (output / "gitleaks-secrets.json").write_text("[1]")
    assert CliRunner().invoke(app, ["report", str(output)]).exit_code == 3


def test_unsupported_trivy_report(tmp_path: Path) -> None:
    with pytest.raises(InvalidReport):
        sanitize({"SchemaVersion": 2}, ScanKind.DEPENDENCY, tmp_path)


def test_semgrep_error(tmp_path: Path) -> None:
    data = semgrep_payload(tmp_path)
    data["errors"] = [{"message": "parse failure"}]
    with pytest.raises(InvalidReport):
        sanitize(data, ScanKind.SAST, tmp_path)


@pytest.mark.parametrize("archive_link", [False, True])
def test_collect_rejects_top_level_symlinks(tmp_path: Path, archive_link: bool) -> None:
    target = tmp_path / "target"
    target.mkdir()
    archive = tmp_path / "image.tar"
    archive.touch()
    link = tmp_path / "link"
    link.symlink_to(archive if archive_link else target)
    with pytest.raises(ValueError, match="symbolic links"):
        runner.collect(
            target if archive_link else link,
            tmp_path / "out",
            tmp_path / "cache",
            tmp_path / "rules.yml",
            [ScanKind.CONTAINER] if archive_link else [ScanKind.SAST],
            30,
            None,
            link if archive_link else None,
            None,
            None,
        )
