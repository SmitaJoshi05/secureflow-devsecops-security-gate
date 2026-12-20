import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from uuid import uuid4

import pytest

from secureflow_cli import runner
from secureflow_cli.submit import SubmitError, bundle_body, endpoint, submit


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "file:///tmp",
        "https://user@example.com",
        "https://example.com/path",
        "https://example.com/?x=1",
    ],
)
def test_invalid_origins(url):
    with pytest.raises(SubmitError):
        endpoint(url, uuid4())


def test_https_and_loopback():
    project = uuid4()
    assert endpoint("https://example.com", project).endswith(f"/projects/{project}/scans")
    assert endpoint("http://127.0.0.1:8000", project).startswith("http://127.0.0.1:8000/")


def test_bundle_upload_and_no_redirect(tmp_path: Path):
    project = uuid4()
    run_id = uuid4()
    token = "sfci_" + "a" * 43
    report = tmp_path / "gitleaks-secrets.json"
    runner.json_write(report, [])
    runner.json_write(
        tmp_path / "manifest.json",
        {
            "schema_version": 1,
            "status": "complete",
            "run_id": str(run_id),
            "executions": [
                {
                    "kind": "gitleaks:secrets",
                    "status": "complete",
                    "report_file": report.name,
                    "report_sha256": runner.file_digest(report),
                }
            ],
        },
    )
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(
                (
                    self.headers["Authorization"],
                    self.rfile.read(int(self.headers["Content-Length"])),
                )
            )
            if len(seen) == 2:
                self.send_response(307)
                self.send_header("Location", "/other")
                self.end_headers()
                return
            result = {
                "id": str(uuid4()),
                "project_id": str(project),
                "client_run_id": str(run_id),
                "status": "complete",
                "finding_count": 0,
            }
            self.send_response(201)
            self.end_headers()
            self.wfile.write(json.dumps(result).encode())

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            result = submit(tmp_path, origin, project, token, 5)
            assert result["finding_count"] == 0 and not result["replayed"]
            assert seen[0][0] == f"Bearer {token}"
            assert seen[0][1] == bundle_body(tmp_path)
            with pytest.raises(SubmitError, match="HTTP 307"):
                submit(tmp_path, origin, project, token, 5)
            assert len(seen) == 2
        finally:
            server.shutdown()
            worker.join()
    report.write_text("changed")
    with pytest.raises(ValueError):
        bundle_body(tmp_path)
