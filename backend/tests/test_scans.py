# ruff: noqa: F811
import base64
import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from test_identity import (
    client,  # noqa: F401
    create_project,
    credential,
    login,
    member,
    user_id,
)

from app.models import Finding, ScanRun


def encode(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest()


def bundle():
    t = datetime.now(UTC).isoformat()
    semgrep = {
        "version": "1.190.0",
        "errors": [],
        "results": [
            {
                "check_id": "python.rule",
                "path": "src/a.py",
                "start": {"line": 2},
                "extra": {"severity": "ERROR", "lines": "DO_NOT_STORE_RAW_SOURCE"},
            }
        ]
        * 2,
    }
    gitleaks = [
        {
            "RuleID": "generic",
            "File": "src/a.py",
            "StartLine": 7,
            "Secret": "DO_NOT_STORE_RAW_SECRET",
        }
    ]
    data = {
        "SchemaVersion": 2,
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-test",
                        "PkgName": "example",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "2.0",
                        "Severity": "CRITICAL",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    }
                ],
            }
        ],
    }
    config = {
        "SchemaVersion": 2,
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {"ID": "CONFIG-test", "Severity": "MEDIUM", "CauseMetadata": {"StartLine": 1}}
                ],
            }
        ],
    }
    container = {**data, "ArtifactType": "container_image"}
    reports = {}
    executions = []
    for kind, report, version, count, code in [
        ("semgrep:sast", semgrep, "1.190.0", 2, 1),
        ("gitleaks:secrets", gitleaks, "8.30.1", 1, 10),
        ("trivy:dependency", data, "0.77.0", 1, 10),
        ("trivy:configuration", config, "0.77.0", 1, 10),
        ("trivy:container", container, "0.77.0", 1, 10),
    ]:
        name = kind.replace(":", "-") + ".json"
        reports[name], digest = encode(report)
        executions.append(
            {
                "kind": kind,
                "status": "complete",
                "version": version,
                "started_at": t,
                "finished_at": t,
                "exit_code": code,
                "report_file": name,
                "report_sha256": digest,
                "finding_count": count,
                "error_code": None,
            }
        )
    manifest = {
        "schema_version": 1,
        "run_id": str(uuid4()),
        "target_name": "test",
        "started_at": t,
        "finished_at": t,
        "commit_sha": "a" * 40,
        "branch": "main",
        "image_reference": None,
        "archive_sha256": "b" * 64,
        "semgrep_rules_sha256": "c" * 64,
        "status": "complete",
        "executions": executions,
    }
    return {"manifest": encode(manifest)[0], "reports": reports}


def mutate(payload, fn):
    manifest = json.loads(base64.b64decode(payload["manifest"]))
    fn(manifest)
    payload["manifest"] = encode(manifest)[0]


@pytest.fixture
def project(client):
    login(client)
    project_id = create_project(client)
    token = credential(client, project_id)["token"]
    return project_id, {"Authorization": "Bearer " + token}


def endpoint(project):
    return f"/api/v1/projects/{project}/scans"


def test_all_categories_and_dedup(client, project, engine):
    pid, auth = project
    payload = bundle()
    response = client.post(endpoint(pid), json=payload, headers=auth)
    assert response.status_code == 201, response.text
    scan = response.json()
    assert scan["finding_count"] == 5
    replay = client.post(endpoint(pid), json=payload, headers=auth)
    assert replay.status_code == 200 and replay.json()["id"] == scan["id"]
    findings = client.get(f"{endpoint(pid)}/{scan['id']}/findings").json()
    assert len(findings) == 5
    assert {f["severity"] for f in findings} == {"high", "medium", "critical"}
    assert next(f for f in findings if f["category"] == "semgrep:sast")["occurrences"] == 2
    assert "DO_NOT_STORE" not in json.dumps(findings)
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanRun)) == 1
        assert db.scalar(select(func.count()).select_from(Finding)) == 5
    conflicting = dict(payload)
    mutate(conflicting, lambda m: m.update(branch="other"))
    assert client.post(endpoint(pid), json=conflicting, headers=auth).status_code == 409
    # New runs retain the stable fingerprint for identical evidence.
    second = dict(payload)
    mutate(second, lambda m: m.update(run_id=str(uuid4())))
    new = client.post(endpoint(pid), json=second, headers=auth).json()
    second_rows = client.get(f"{endpoint(pid)}/{new['id']}/findings").json()
    assert {f["fingerprint"] for f in second_rows} == {f["fingerprint"] for f in findings}


@pytest.mark.parametrize(
    "issue",
    [
        "bad_hash",
        "bad_count",
        "status",
        "unexpected",
        "duplicate",
        "timestamp",
        "encoding",
        "duplicate_outer",
    ],
)
def test_invalid_bundle_atomic(client, project, engine, issue):
    pid, auth = project
    payload = bundle()
    if issue == "bad_hash":
        mutate(payload, lambda m: m["executions"][0].update(report_sha256="f" * 64))
    elif issue == "bad_count":
        mutate(payload, lambda m: m["executions"][0].update(finding_count=0))
    elif issue == "status":
        mutate(payload, lambda m: m.update(status="error"))
    elif issue == "unexpected":
        payload["reports"].pop("trivy-container.json")
    elif issue == "duplicate":
        mutate(payload, lambda m: m["executions"].__setitem__(4, m["executions"][0]))
    elif issue == "timestamp":
        mutate(payload, lambda m: m.update(started_at="2026-01-01T00:00:00"))
    elif issue == "encoding":
        payload["manifest"] = "not base64!"
    if issue == "duplicate_outer":
        response = client.post(
            endpoint(pid),
            content='{"manifest":"a","manifest":"b","reports":{}}',
            headers={**auth, "Content-Type": "application/json"},
        )
    else:
        response = client.post(endpoint(pid), json=payload, headers=auth)
    assert response.status_code == 422, response.text
    assert "DO_NOT_STORE" not in response.text
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanRun)) == 0


def test_partial_failed_scan(client, project):
    pid, auth = project
    payload = bundle()

    def fail(m):
        m["status"] = "error"
        m["executions"][0].update(
            status="timeout",
            exit_code=None,
            finding_count=None,
            report_file=None,
            report_sha256=None,
            error_code="scanner_execution_failed",
        )

    mutate(payload, fail)
    payload["reports"].pop("semgrep-sast.json")
    res = client.post(endpoint(pid), json=payload, headers=auth)
    assert res.status_code == 201, res.text
    assert res.json()["status"] == "error" and res.json()["finding_count"] == 4


def test_project_scope_and_history(client, project):
    pid, auth = project
    other = create_project(client, "Other")
    wrong_scope = credential(client, pid, ["scan:evaluate"])["token"]
    assert client.post(endpoint(pid), json=bundle()).status_code == 401
    assert client.post(endpoint(other), json=bundle(), headers=auth).status_code == 403
    assert (
        client.post(
            endpoint(pid), json=bundle(), headers={"Authorization": "Bearer " + wrong_scope}
        ).status_code
        == 403
    )
    result = client.post(endpoint(pid), json=bundle(), headers=auth)
    sid = result.json()["id"]
    assert client.get(f"{endpoint(other)}/{sid}").status_code == 404
    uid = user_id(client, "developer")
    assert member(client, pid, uid).status_code == 204
    login(client, "developer")
    assert client.get(endpoint(pid)).status_code == 200
    assert client.get(endpoint(other)).status_code == 404
    assert client.get(f"{endpoint(pid)}/{sid}/findings?limit=2").status_code == 200
    assert len(client.get(f"{endpoint(pid)}/{sid}/findings?limit=2").json()) == 2


def test_scan_body_limit(client, project):
    pid, auth = project
    result = client.post(endpoint(pid), content=b"x" * (8 * 1024 * 1024 + 1), headers=auth)
    assert result.status_code == 413
