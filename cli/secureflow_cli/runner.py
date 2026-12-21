"""Execute pinned scanner tools on an authorized local target; no shell or raw logs."""

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from secureflow_cli.models import VERSIONS, Execution, ScanKind, Status
from secureflow_cli.sanitize import InvalidReport, sanitize

RULES = Path(__file__).resolve().parent / "rules"
MAX_REPORT = 16 * 1024 * 1024
MAX_FILES = 100_000
VERSION_RE = re.compile(r"\b\d+\.\d+\.\d+\b")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,400}@sha256:[0-9a-f]{64}")
SOURCE_KINDS = (ScanKind.SAST, ScanKind.DEPENDENCY, ScanKind.CONFIGURATION, ScanKind.SECRETS)


def utc() -> str:
    return datetime.now(UTC).isoformat()


def file_digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def json_write(path: Path, value: Any) -> None:
    # Exclusive creation, no accidental overwrite, and private output permissions.
    encoded = (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_REPORT:
        raise InvalidReport("oversized sanitized report")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(encoded)


def reject_constant(value: str) -> Any:
    raise InvalidReport(f"unsupported JSON constant: {value}")


def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidReport("duplicate JSON key")
        result[key] = value
    return result


def json_read(path: Path, maximum: int = MAX_REPORT) -> Any:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > maximum:
        raise InvalidReport("missing or oversized report")
    with path.open("rb") as f:
        raw = f.read(maximum + 1)
    if len(raw) > maximum:
        raise InvalidReport("oversized report")
    return json.loads(raw, parse_constant=reject_constant, object_pairs_hook=unique_keys)


def preflight(target: Path) -> None:
    if not target.is_dir():
        raise ValueError("target must be an existing directory")
    count = 0

    # Refuse symlinks, devices, sockets and FIFOs. Target must remain stable during scan.
    def on_error(_: OSError) -> None:
        raise ValueError("target is unreadable")

    for root, dirs, files in os.walk(target, followlinks=False, onerror=on_error):
        for name in dirs + files:
            path = Path(root, name)
            mode = path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError("target contains symlinks or unsupported filesystem entries")
            count += 1
            if count > MAX_FILES:
                raise ValueError("target contains too many filesystem entries")


def scanner_env(home: Path) -> dict[str, str]:
    allowed = {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "SYSTEMROOT",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    }
    result = {k: v for k, v in os.environ.items() if k in allowed}
    result.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home),
            "XDG_CACHE_HOME": str(home),
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )
    return result


def terminate(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def invoke(
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    monitored: Path,
    stdout: Any = subprocess.DEVNULL,
    maximum: int = MAX_REPORT,
) -> tuple[int | None, Status | None]:
    try:
        # Only fixed argument vectors with validated local paths; never invoke a shell.
        with subprocess.Popen(  # noqa: S603
            args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as process:
            deadline = time.monotonic() + timeout
            while process.poll() is None:
                if time.monotonic() >= deadline:
                    terminate(process)
                    return None, Status.TIMEOUT
                if monitored.exists() and monitored.stat().st_size > maximum:
                    terminate(process)
                    return None, Status.INVALID_REPORT
                time.sleep(0.10)
            return process.returncode, None
    except (OSError, ValueError):
        return None, Status.FAILED


def probe(
    tool: str, cwd: Path, env: dict[str, str]
) -> tuple[str | None, str | None, Status | None]:
    exe = shutil.which(tool)
    if exe is None:
        return None, None, Status.MISSING_TOOL
    exe = str(Path(exe).resolve())
    path = cwd / "version.txt"
    with path.open("wb") as output:
        rc, failure = invoke(
            [exe, "version" if tool == "gitleaks" else "--version"],
            cwd,
            env,
            45,
            path,
            stdout=output,
            maximum=4096,
        )
    if failure or rc != 0 or path.stat().st_size > 4096:
        return exe, None, failure or Status.FAILED
    match = VERSION_RE.search(path.read_text(encoding="utf-8", errors="replace"))
    version = match.group(0) if match else None
    return exe, version, None if version == VERSIONS[tool] else Status.UNSUPPORTED_VERSION


def command(
    kind: ScanKind,
    exe: str,
    target: Path,
    report: Path,
    cache: Path,
    rules: Path,
    image: str | None,
    archive: Path | None,
) -> tuple[list[str], int]:
    if kind == ScanKind.SAST:
        return [
            exe,
            "scan",
            "--config",
            str(rules),
            "--json",
            "--output",
            str(report),
            "--metrics",
            "off",
            "--disable-version-check",
            "--strict",
            "--error",
            "--disable-nosem",
            "--no-git-ignore",
            "--exclude",
            ".git",
            str(target),
        ], 1
    if kind == ScanKind.SECRETS:
        return [
            exe,
            "dir",
            "--config",
            str(RULES / "gitleaks.toml"),
            "--gitleaks-ignore-path",
            str(RULES / "empty.ignore"),
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            "10",
            "--no-banner",
            str(target),
        ], 10
    common = [
        "--format",
        "json",
        "--output",
        str(report),
        "--exit-code",
        "10",
        "--skip-version-check",
        "--cache-dir",
        str(cache),
        "--ignorefile",
        "",
        "--quiet",
    ]
    if kind == ScanKind.DEPENDENCY:
        return [
            exe,
            "fs",
            *common,
            "--scanners",
            "vuln",
            "--offline-scan",
            "--skip-dirs",
            ".git",
            str(target),
        ], 10
    if kind == ScanKind.CONFIGURATION:
        return [
            exe,
            "config",
            *common,
            "--skip-check-update",
            "--skip-dirs",
            ".git",
            str(target),
        ], 10
    if archive is not None:
        return [
            exe,
            "image",
            *common,
            "--scanners",
            "vuln",
            "--offline-scan",
            "--input",
            str(archive),
        ], 10
    if image is None:
        raise ValueError("container scan requires an image or archive")
    return [
        exe,
        "image",
        *common,
        "--scanners",
        "vuln",
        "--offline-scan",
        "--image-src",
        "remote",
        image,
    ], 10


def execute(
    kind: ScanKind,
    target: Path,
    output: Path,
    cache: Path,
    rules: Path,
    timeout: int,
    image: str | None = None,
    archive: Path | None = None,
) -> Execution:
    start = utc()
    tool = kind.value.split(":")[0]
    with tempfile.TemporaryDirectory(prefix="secureflow-scanner-") as temporary:
        root = Path(temporary)
        env = scanner_env(root)
        exe, version, error = probe(tool, root, env)
        if error or exe is None:
            return Execution(
                kind.value,
                error or Status.FAILED,
                version,
                start,
                utc(),
                error_code="tool_probe_failed",
            )
        raw_path = root / "raw.json"
        args, finding_exit = command(kind, exe, target, raw_path, cache, rules, image, archive)
        exit_code, failure = invoke(args, root, env, timeout, raw_path)
        if failure or exit_code not in (0, finding_exit):
            return Execution(
                kind.value,
                failure or Status.FAILED,
                version,
                start,
                utc(),
                exit_code,
                error_code="scanner_execution_failed",
            )
        try:
            payload = json_read(raw_path)
            clean, count = sanitize(payload, kind, target)
            if (exit_code == finding_exit) != (count > 0):
                raise InvalidReport("exit status inconsistent with findings")
            # Keep sanitized scanner-native evidence, not raw output.
            filename = kind.value.replace(":", "-") + ".json"
            result_path = output / filename
            json_write(result_path, clean)
            return Execution(
                kind.value,
                Status.COMPLETE,
                version,
                start,
                utc(),
                exit_code,
                count,
                filename,
                file_digest(result_path),
            )
        except (InvalidReport, OSError, UnicodeError, ValueError, TypeError, RecursionError):
            return Execution(
                kind.value,
                Status.INVALID_REPORT,
                version,
                start,
                utc(),
                exit_code,
                error_code="invalid_scanner_output",
            )


def collect(
    target: Path,
    output: Path,
    cache: Path,
    rules: Path,
    kinds: list[ScanKind],
    timeout: int,
    image: str | None,
    archive: Path | None,
    commit: str | None,
    branch: str | None,
) -> dict[str, Any]:
    if os.name != "posix":
        raise ValueError("scanner runner requires POSIX (Linux/macOS/WSL)")
    if target.is_symlink() or (archive is not None and archive.is_symlink()):
        raise ValueError("target and archive must not be symbolic links")
    target, output, cache, rules = (p.resolve() for p in (target, output, cache, rules))
    if output.is_relative_to(target) or cache.is_relative_to(target):
        raise ValueError("output and cache must be outside the scan target")
    if output.exists() or not output.parent.is_dir():
        raise ValueError("output must be a new directory with an existing parent")
    if not rules.is_file():
        raise ValueError("trusted local Semgrep rule file required")
    if len(kinds) != len(set(kinds)) or not kinds:
        raise ValueError("select distinct scan categories")
    if not 1 <= timeout <= 3600:
        raise ValueError("timeout must be in 1–3600 seconds")
    if image and not IMAGE_RE.fullmatch(image):
        raise ValueError("remote image must be a digest-pinned OCI reference")
    if archive:
        archive = archive.resolve()
        if not archive.is_file():
            raise ValueError("image archive must exist")
    if image and archive or (ScanKind.CONTAINER in kinds) != bool(image or archive):
        raise ValueError("select exactly one image or archive for the container scan")
    if commit and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise ValueError("commit must be a 40- or 64-character lowercase hexadecimal SHA")
    if branch and (len(branch) > 255 or not re.fullmatch(r"[a-zA-Z0-9._/-]+", branch)):
        raise ValueError("invalid branch descriptor")
    preflight(target)
    cache.mkdir(parents=True, mode=0o700, exist_ok=True)
    output.mkdir(mode=0o700)
    digest_before = file_digest(archive) if archive else None
    started = utc()
    executions = [execute(k, target, output, cache, rules, timeout, image, archive) for k in kinds]
    # Archive identity is distinct from the manifest/registry image digest.
    archive_changed = bool(archive and file_digest(archive) != digest_before)
    if archive_changed:
        for i, entry in enumerate(executions):
            if entry.kind == ScanKind.CONTAINER.value:
                if entry.report_file:
                    (output / entry.report_file).unlink()
                executions[i] = Execution(
                    entry.kind,
                    Status.INVALID_REPORT,
                    entry.version,
                    entry.started_at,
                    utc(),
                    entry.exit_code,
                    error_code="archive_changed_during_scan",
                )
    manifest = {
        "schema_version": 1,
        "run_id": str(uuid4()),
        "started_at": started,
        "finished_at": utc(),
        "target_name": target.name,
        "commit_sha": commit,
        "branch": branch,
        "image_reference": image,
        "archive_sha256": digest_before,
        "status": "complete" if all(e.status == Status.COMPLETE for e in executions) else "error",
        "executions": [asdict(e) for e in executions],
        "semgrep_rules_sha256": file_digest(rules) if ScanKind.SAST in kinds else None,
    }
    json_write(output / "manifest.json", manifest)
    return manifest


def verify_bundle(output: Path) -> dict[str, Any]:
    """Inspect an existing local bundle; never treat it as a deployment decision."""
    data = json_read(output / "manifest.json")
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise InvalidReport("unsupported manifest")
    entries = data.get("executions")
    if not isinstance(entries, list) or not entries or len(entries) > len(ScanKind):
        raise InvalidReport("invalid manifest executions")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise InvalidReport("invalid execution")
        try:
            kind = ScanKind(entry["kind"])
            status = Status(entry["status"])
        except (KeyError, ValueError, TypeError) as exc:
            raise InvalidReport("invalid scan kind or status") from exc
        if kind in seen:
            raise InvalidReport("duplicate scan category")
        seen.add(kind)
        if status == Status.COMPLETE:
            expected = kind.value.replace(":", "-") + ".json"
            report = output / expected
            if entry.get("report_file") != expected or report.is_symlink() or not report.is_file():
                raise InvalidReport("invalid report path")
            if report.stat().st_size > MAX_REPORT or file_digest(report) != entry.get(
                "report_sha256"
            ):
                raise InvalidReport("report integrity check failed")
        elif entry.get("report_file") is not None:
            raise InvalidReport("failed execution must not include a report")
    expected_status = (
        "complete" if all(e["status"] == Status.COMPLETE for e in entries) else "error"
    )
    if data.get("status") != expected_status:
        raise InvalidReport("manifest status inconsistent")
    return data
