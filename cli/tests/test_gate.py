import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from secureflow_cli.gate import evaluate_gate
from secureflow_cli.main import app
from secureflow_cli.submit import SubmitError


@pytest.mark.parametrize(
    ("decision", "strict", "code"),
    [("PASS", False, 0), ("WARN", False, 0), ("WARN", True, 2), ("BLOCK", False, 2)],
)
def test_gate_cli_exit(monkeypatch, decision, strict, code):
    monkeypatch.setenv("SECUREFLOW_TOKEN", "sfci_" + "a" * 43)
    monkeypatch.setattr(
        "secureflow_cli.main.evaluate_gate", lambda *args: {"decision": decision, "reasons": []}
    )
    args = [
        "gate",
        str(uuid4()),
        "--server",
        "http://localhost:8000",
        "--project",
        str(uuid4()),
        "--environment",
        "development",
        "--commit",
        "a" * 40,
        "--branch",
        "main",
        "--json",
    ]
    if strict:
        args.append("--fail-on-warn")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == code, result.output


def test_gate_unavailable_exit(monkeypatch):
    def unavailable(*args):
        raise SubmitError("Gate unavailable")

    monkeypatch.setattr("secureflow_cli.main.evaluate_gate", unavailable)
    result = CliRunner().invoke(
        app,
        [
            "gate",
            str(uuid4()),
            "--server",
            "http://localhost:8000",
            "--project",
            str(uuid4()),
            "--environment",
            "development",
            "--commit",
            "a" * 40,
            "--branch",
            "main",
        ],
    )
    assert result.exit_code == 3


def test_http_gate_rejects_redirect_and_mismatch():
    project, scan = uuid4(), uuid4()
    token = "sfci_" + "a" * 43
    release = dict(
        environment="development",
        commit_sha="a" * 40,
        branch="main",
        archive_sha256=None,
        image_reference=None,
    )
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(
                (
                    self.path,
                    self.headers["Authorization"],
                    self.rfile.read(int(self.headers["Content-Length"])),
                )
            )
            if len(seen) == 4:
                self.send_response(307)
                self.send_header("Location", "/unexpected")
                self.end_headers()
                return
            created = datetime.now(UTC) - timedelta(minutes=2)
            answer = {
                "id": str(uuid4()),
                "project_id": str(project),
                "scan_id": str(scan),
                "environment": "development",
                "release": release,
                "decision": "PASS",
                "created_at": created.isoformat(),
                "expires_at": (created + timedelta(minutes=15)).isoformat(),
                "reasons": [],
            }
            if len(seen) == 2:
                answer["scan_id"] = str(uuid4())
            if len(seen) == 3:
                answer["expires_at"] = (created + timedelta(minutes=1)).isoformat()
            self.send_response(201)
            self.end_headers()
            self.wfile.write(json.dumps(answer).encode())

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            assert evaluate_gate(origin, project, scan, token, release, 5)["decision"] == "PASS"
            assert (
                seen[0][0] == f"/api/v1/integrations/projects/{project}/scans/{scan}/gate-decisions"
            )
            assert seen[0][1] == f"Bearer {token}"
            for _ in range(3):
                with pytest.raises(SubmitError):
                    evaluate_gate(origin, project, scan, token, release, 5)
            assert len(seen) == 4
        finally:
            server.shutdown()
            worker.join()
