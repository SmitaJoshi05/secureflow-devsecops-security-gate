"""Exercise the authenticated CLI HTTP submission with actual scanner-generated reports."""
import argparse
import http.client
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import uvicorn
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.auth.security import digest, hash_password
from app.core.config import Settings
from app.main import create_app
from app.models import Finding, FindingRisk, GateDecision, IntegrationCredential, Project, RiskAssessment, ScanRun, User
from app.models.sbom import SBOM, Component

ROOT = Path(__file__).resolve().parents[1]


def smoke(bundle: Path, cli_python: str) -> None:
    with tempfile.TemporaryDirectory(prefix="secureflow-ingestion-smoke-") as tmp:
        engine = create_engine(f"sqlite:///{tmp}/db")
        cfg = Config(str(ROOT / "backend/alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
        raw = "sfci_" + secrets.token_urlsafe(32)
        with Session(engine) as db:
            user = User(email="smoke@example.test", display_name="Smoke", role="admin",
                        password_hash=hash_password(secrets.token_urlsafe(32)))
            db.add(user)
            db.flush()
            project = Project(name="Scanner smoke", owner_id=user.id)
            db.add(project)
            db.flush()
            pid = project.id
            db.add(IntegrationCredential(project_id=pid, created_by=user.id, name="Smoke",
                                         token_hash=digest(raw), scopes=["scan:submit", "scan:evaluate", "sbom:submit"],
                                         expires_at=datetime.now(UTC) + timedelta(hours=1)))
            db.commit()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
            app = create_app(Settings(db_password="disposable-smoke-only"), engine)
            server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
            worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            worker.start()
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("server did not start")
                args = [cli_python, "-m", "secureflow_cli.main", "submit", str(bundle),
                        "--server", origin, "--project", str(pid), "--json"]
                env = {**os.environ, "SECUREFLOW_TOKEN": raw, "PYTHONPATH": str(ROOT / "cli")}
                first = subprocess.run(args, env=env, cwd=ROOT / "cli", capture_output=True,
                                       text=True, check=True, timeout=90)
                result = json.loads(first.stdout)
                assert result["finding_count"] > 0 and result["status"] == "complete"
                replay = subprocess.run(args, env=env, cwd=ROOT / "cli", capture_output=True,
                                        text=True, check=True, timeout=90)
                assert json.loads(replay.stdout)["replayed"]
                with Session(engine) as db:
                    scan = db.get(ScanRun, UUID(result["scan_id"]))
                    assert scan is not None and scan.project_id == pid
                    assert db.scalar(select(func.count()).select_from(ScanRun)) == 1
                    assert db.scalar(select(func.count()).select_from(Finding)) == result["finding_count"]
                    kinds = set(db.scalars(select(Finding.category)))
                    assert len(kinds) == 5, kinds
                route = f"/api/v1/integrations/projects/{pid}/scans/{result['scan_id']}/risk-assessments"
                connection = http.client.HTTPConnection("127.0.0.1", listener.getsockname()[1], timeout=30)
                try:
                    headers = {"Authorization": "Bearer " + raw, "Content-Type": "application/json"}
                    for expected in (201, 200):
                        connection.request("POST", route, body=json.dumps({"environment": "development"}), headers=headers)
                        response = connection.getresponse()
                        assessment = json.loads(response.read())
                        assert response.status == expected, response.status
                        assert 0 <= assessment["risk_score"] <= 100
                        assert assessment["finding_count"] == result["finding_count"]
                        assert assessment["evidence_state"] == "collected"
                    with Session(engine) as db:
                        assert db.scalar(select(func.count()).select_from(RiskAssessment)) == 1
                        assert db.scalar(select(func.count()).select_from(FindingRisk)) == result["finding_count"]
                finally:
                    connection.close()
                manifest = json.loads((bundle / "manifest.json").read_text())
                gate_args = [cli_python, "-m", "secureflow_cli.main", "gate", result["scan_id"],
                             "--server", origin, "--project", str(pid), "--environment", "development",
                             "--commit", manifest["commit_sha"] or "a" * 40, "--branch", manifest["branch"] or "main",
                             "--archive-sha256", manifest["archive_sha256"], "--json"]
                gate = subprocess.run(gate_args, env=env, cwd=ROOT / "cli", capture_output=True,
                                      text=True, timeout=90)
                assert gate.returncode == 2, gate.stderr
                decision = json.loads(gate.stdout)
                assert decision["decision"] == "BLOCK"
                assert "secret_detected" in {r["code"] for r in decision["reasons"]}
                with Session(engine) as db:
                    assert db.scalar(select(func.count()).select_from(GateDecision)) == 1
                # Exercise the same fail-closed adapter used by the protected workflow.
                # The live scanner test retained the exact archive it scanned.
                archive = Path(str(bundle) + ".tar")
                summary = Path(tmp) / "gate-summary.json"
                ci_env = {**env, "SECUREFLOW_URL": origin,
                          "SECUREFLOW_PROJECT_ID": str(pid)}
                ci_args = [cli_python, str(ROOT / "scripts/ci_gate.py"),
                           "--bundle", str(bundle), "--archive", str(archive),
                           "--sbom-dir", str(bundle) + ".sbom",
                           "--commit", manifest["commit_sha"], "--branch", manifest["branch"],
                           "--environment", "development", "--report", str(summary)]
                ci_gate = subprocess.run(ci_args, env=ci_env, cwd=ROOT, capture_output=True,
                                         text=True, timeout=180)
                assert ci_gate.returncode == 2, ci_gate.stdout
                report = json.loads(summary.read_text())
                assert report["decision"] == "BLOCK" and report["scan_id"] == result["scan_id"]
                assert report["archive_sha256"] == manifest["archive_sha256"]
                assert raw not in summary.read_text()
                assert report["sbom_formats"] == "cyclonedx, spdx"
                with Session(engine) as db:
                    inventories = list(db.scalars(select(SBOM)))
                    assert {item.format for item in inventories} == {"cyclonedx", "spdx"}
                    assert all(item.component_count > 0 for item in inventories)
                    assert db.scalar(select(func.count()).select_from(Component)) >= 2
                print("Real Syft CycloneDX and SPDX inventories submitted and matched to release")
                denied = subprocess.run(ci_args, env={**ci_env, "SECUREFLOW_TOKEN": "sfci_" + "x" * 43},
                                        cwd=ROOT, capture_output=True, text=True, timeout=180)
                assert denied.returncode == 3
                assert json.loads(summary.read_text())["decision"] == "ERROR"
                with Session(engine) as db:
                    assert db.scalar(select(func.count()).select_from(GateDecision)) == 2
                # A real clean five-category scan and its separately cataloged archive
                # traverse the same HTTP APIs and strict adapter, with no policy waiver.
                clean_bundle = Path(str(bundle) + ".clean")
                clean_archive = Path(str(clean_bundle) + ".tar")
                clean_manifest = json.loads((clean_bundle / "manifest.json").read_text())
                clean_args = [
                    cli_python, str(ROOT / "scripts/ci_gate.py"),
                    "--bundle", str(clean_bundle), "--archive", str(clean_archive),
                    "--sbom-dir", str(clean_bundle) + ".sbom",
                    "--commit", clean_manifest["commit_sha"], "--branch", clean_manifest["branch"],
                    "--environment", "development", "--report", str(summary),
                ]
                receipt = Path(tmp) / "simulated-handoff.json"
                handoff_args = [
                    cli_python, str(ROOT / "scripts/release_handoff.py"),
                    "--report", str(summary), "--archive", str(clean_archive),
                    "--commit", clean_manifest["commit_sha"], "--branch", clean_manifest["branch"],
                    "--environment", "development", "--project", str(pid),
                    "--receipt", str(receipt),
                ]
                # ERROR and BLOCK must never create a simulated handoff receipt.
                forbidden = subprocess.run(handoff_args, cwd=ROOT, capture_output=True,
                                           text=True, timeout=30)
                assert forbidden.returncode == 3 and not receipt.exists()
                blocked_args = [*handoff_args]
                for flag, value in (("--archive", str(archive)), ("--commit", manifest["commit_sha"])):
                    blocked_args[blocked_args.index(flag) + 1] = value
                # Re-evaluate the vulnerable candidate before checking a matching BLOCK.
                blocked = subprocess.run(ci_args, env=ci_env, cwd=ROOT, capture_output=True,
                                         text=True, timeout=180)
                assert blocked.returncode == 2
                refused = subprocess.run(blocked_args, cwd=ROOT, capture_output=True,
                                         text=True, timeout=30)
                assert refused.returncode == 3 and not receipt.exists()
                approved = subprocess.run(clean_args, env=ci_env, cwd=ROOT, capture_output=True,
                                          text=True, timeout=180)
                assert approved.returncode == 0, approved.stdout
                clean_report = json.loads(summary.read_text())
                assert clean_report["decision"] == "PASS" and clean_report["sbom_formats"] == "cyclonedx, spdx"
                with Session(engine) as db:
                    clean_scan = db.get(ScanRun, UUID(clean_report["scan_id"]))
                    assert clean_scan is not None and clean_scan.finding_count == 0
                    assert clean_scan.project_id == pid
                allowed = subprocess.run(handoff_args, cwd=ROOT, capture_output=True,
                                         text=True, timeout=30)
                assert allowed.returncode == 0, allowed.stderr
                checked = json.loads(receipt.read_text())
                assert checked["simulation"] is True and checked["handoff"] == "PERMITTED"
                assert checked["archive_sha256"] == clean_manifest["archive_sha256"]
                assert raw not in receipt.read_text()
                receipt.unlink()
                # The same PASS report cannot authorize different archive bytes.
                other = Path(tmp) / "changed.tar"
                other.write_bytes(clean_archive.read_bytes() + b"changed")
                tampered = [*handoff_args]
                tampered[tampered.index("--archive") + 1] = str(other)
                denied_handoff = subprocess.run(tampered, cwd=ROOT, capture_output=True,
                                                 text=True, timeout=30)
                assert denied_handoff.returncode == 3 and not receipt.exists()
                print("Real clean five-category scan and dual SBOMs returned PASS; simulated handoff permitted")
                print("Real BLOCK, invalid-token ERROR and changed archive denied handoff; no deployment performed")
                print("CI adapter refused vulnerable evidence (exit 2) and invalid credential (exit 3)")
                print("Deployment gate blocked real scanner fixture; CLI exit 2")
                print(f"Contextual risk assessment passed: {assessment['risk_score']}/100, {assessment['risk_level']}, replay safe")
                print(f"Real CLI-to-API ingestion passed: {result['finding_count']} unique findings, five categories, replay safe")
            finally:
                server.should_exit = True
                worker.join(timeout=15)
        engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("cli_python")
    args = parser.parse_args()
    smoke(args.bundle.resolve(), args.cli_python)
