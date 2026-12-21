"""SecureFlow CLI: collect evidence and evaluate deployment policy."""

import json
import os
import tempfile
from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer

from secureflow_cli.gate import evaluate_gate
from secureflow_cli.models import VERSIONS, ScanKind
from secureflow_cli.runner import (
    RULES,
    SOURCE_KINDS,
    collect,
    probe,
    scanner_env,
    verify_bundle,
)
from secureflow_cli.sanitize import InvalidReport
from secureflow_cli.submit import SubmitError
from secureflow_cli.submit import submit as submit_bundle

DEFAULT_CACHE = Path.home() / ".cache" / "secureflow" / "trivy"

app = typer.Typer(
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="SecureFlow — local security report collection and server-side release gate",
)


def render(manifest: dict, machine: bool) -> None:  # type: ignore[type-arg]
    if machine:
        typer.echo(json.dumps(manifest, sort_keys=True))
        return
    typer.echo(f"Scan collection: {manifest['status'].upper()} (not a deployment decision)")
    for entry in manifest["executions"]:
        count = entry.get("finding_count")
        suffix = f" — {count} findings" if count is not None else ""
        typer.echo(f"  {entry['kind']}: {entry['status']}{suffix}")


@app.command()
def doctor(
    machine: Annotated[bool, typer.Option("--json", help="Machine-readable result")] = False,
) -> None:
    """Verify the pinned scanner versions available on PATH."""
    if os.name != "posix":
        typer.echo("Scanner runner requires POSIX (Linux/macOS/WSL).", err=True)
        raise typer.Exit(3)
    result = {}
    with tempfile.TemporaryDirectory(prefix="secureflow-doctor-") as tmp:
        root = Path(tmp)
        for tool, expected in VERSIONS.items():
            _, version, failure = probe(tool, root, scanner_env(root))
            result[tool] = {
                "expected": expected,
                "version": version,
                "status": failure.value if failure else "available",
            }
    if machine:
        typer.echo(json.dumps(result))
    else:
        for name, detail in result.items():
            typer.echo(f"{name}: {detail['status']} ({detail['version'] or 'unknown'})")
    if any(item["status"] != "available" for item in result.values()):
        raise typer.Exit(3)


@app.command()
def scan(
    target: Annotated[Path, typer.Option(help="Authorized local directory")],
    output: Annotated[Path, typer.Option(help="New private output directory outside target")],
    kind: Annotated[
        list[ScanKind] | None, typer.Option("--kind", help="Repeat to select scans")
    ] = None,
    image: Annotated[str | None, typer.Option(help="Digest-pinned remote image reference")] = None,
    image_archive: Annotated[
        Path | None, typer.Option(help="Local Docker/OCI image tar archive")
    ] = None,
    rules: Annotated[Path, typer.Option(help="Trusted local Semgrep YAML rule file")] = RULES
    / "semgrep.yaml",
    cache: Annotated[Path, typer.Option(help="Trivy cache outside scan target")] = DEFAULT_CACHE,
    timeout: Annotated[
        int, typer.Option(min=1, max=3600, help="Per-scanner timeout in seconds")
    ] = 600,
    commit: Annotated[str | None, typer.Option(help="Caller-supplied Git commit SHA")] = None,
    branch: Annotated[str | None, typer.Option(help="Caller-supplied Git branch")] = None,
    machine: Annotated[bool, typer.Option("--json", help="Machine-readable manifest")] = False,
) -> None:
    """Run real scanners and write allowlisted reports with a collection manifest."""
    selected = list(kind) if kind else list(SOURCE_KINDS)
    if not kind and (image or image_archive):
        selected.append(ScanKind.CONTAINER)
    try:
        manifest = collect(
            target, output, cache, rules, selected, timeout, image, image_archive, commit, branch
        )
    except (ValueError, OSError, InvalidReport):
        typer.echo(
            "Collection could not start or finish: check target, output and options.", err=True
        )
        raise typer.Exit(3) from None
    render(manifest, machine)
    if manifest["status"] != "complete":
        raise typer.Exit(3)


@app.command()
def report(
    output: Annotated[Path, typer.Argument(help="Collected bundle directory")],
    machine: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Verify report hashes and summarize the collection manifest."""
    try:
        manifest = verify_bundle(output)
    except (InvalidReport, ValueError, OSError, UnicodeError, RecursionError):
        typer.echo("Invalid collection bundle.", err=True)
        raise typer.Exit(3) from None
    render(manifest, machine)
    if manifest["status"] != "complete":
        raise typer.Exit(3)


@app.command()
def submit(
    output: Annotated[Path, typer.Argument(help="Collected bundle directory")],
    server: Annotated[str, typer.Option(help="HTTPS origin or loopback HTTP")],
    project: Annotated[UUID, typer.Option(help="Target project UUID")],
    timeout: Annotated[int, typer.Option(min=1, max=300)] = 90,
    machine: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Submit collected evidence with SECUREFLOW_TOKEN (scan:submit scope)."""
    try:
        result = submit_bundle(
            output, server, project, os.environ.get("SECUREFLOW_TOKEN", ""), timeout
        )
    except SubmitError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(3) from None
    except (ValueError, OSError, RecursionError, TypeError):
        typer.echo("Invalid local bundle or submission parameters.", err=True)
        raise typer.Exit(3) from None
    if machine:
        typer.echo(json.dumps(result))
    else:
        typer.echo(
            f"Stored scan {result['scan_id']}: {result['status']}, "
            f"{result['finding_count']} unique findings (not a deployment decision)"
        )
    if result["status"] != "complete":
        raise typer.Exit(3)


@app.command()
def gate(
    scan_id: Annotated[UUID, typer.Argument(help="Server scan UUID")],
    server: Annotated[str, typer.Option(help="HTTPS origin or loopback HTTP")],
    project: Annotated[UUID, typer.Option(help="Target project UUID")],
    environment: Annotated[str, typer.Option(help="Registered deployment environment")],
    commit: Annotated[str, typer.Option(help="Expected release commit SHA")],
    branch: Annotated[str, typer.Option(help="Expected release branch")],
    image: Annotated[str | None, typer.Option(help="Expected digest-pinned image")] = None,
    archive_sha256: Annotated[
        str | None, typer.Option(help="Expected image archive SHA-256")
    ] = None,
    timeout: Annotated[int, typer.Option(min=1, max=300)] = 90,
    fail_on_warn: Annotated[bool, typer.Option("--fail-on-warn")] = False,
    machine: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Evaluate current policy; exit 2 for BLOCK (or strict WARN), 3 on errors."""
    if environment not in {"development", "testing", "staging", "production"} or (
        image and archive_sha256
    ):
        typer.echo("Invalid release parameters.", err=True)
        raise typer.Exit(3)
    release = {
        "environment": environment,
        "commit_sha": commit,
        "branch": branch,
        "image_reference": image,
        "archive_sha256": archive_sha256,
    }
    try:
        result = evaluate_gate(
            server, project, scan_id, os.environ.get("SECUREFLOW_TOKEN", ""), release, timeout
        )
    except SubmitError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(3) from None
    except (ValueError, OSError, RecursionError, TypeError):
        typer.echo("Gate failed; deployment must not proceed.", err=True)
        raise typer.Exit(3) from None
    if machine:
        typer.echo(json.dumps(result))
    else:
        typer.echo(f"Deployment gate: {result['decision']}")
        for reason in result["reasons"]:
            typer.echo(f"  {reason['action']}: {reason['code']}")
    if result["decision"] == "BLOCK" or (fail_on_warn and result["decision"] == "WARN"):
        raise typer.Exit(2)


if __name__ == "__main__":
    app()
