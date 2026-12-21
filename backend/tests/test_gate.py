# ruff: noqa: F811
import base64
import json
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from test_identity import client, create_project, credential, login, member, user_id, write_headers  # noqa: F401
from test_scans import bundle, encode, endpoint, mutate

from app.auth.security import now
from app.models import GateDecision, GateException, ScanRun


def evidence(mode):
    body = bundle()
    if mode == "all":
        return body

    def edit(m):
        if mode == "partial":
            failed = m["executions"][0]
            body["reports"].pop(failed["report_file"])
            failed.update(
                status="timeout",
                error_code="scanner_execution_failed",
                exit_code=None,
                finding_count=None,
                report_file=None,
                report_sha256=None,
            )
            m["status"] = "error"
        if mode == "no_container":
            removed = m["executions"].pop()
            body["reports"].pop(removed["report_file"])
            m["archive_sha256"] = None
        for execution in m["executions"]:
            name = execution["report_file"]
            if name is None:
                continue
            kind = execution["kind"]
            report = json.loads(base64.b64decode(body["reports"][name]))
            if kind == "semgrep:sast":
                report["results"] = report["results"][:1] if mode == "high" else []
                count = len(report["results"])
            elif kind == "gitleaks:secrets":
                report = []
                count = 0
            else:
                report["Results"] = []
                count = 0
            encoded, sha = encode(report)
            body["reports"][name] = encoded
            execution.update(
                finding_count=count,
                report_sha256=sha,
                exit_code=(1 if kind == "semgrep:sast" else 10) if count else 0,
            )

    mutate(body, edit)
    return body


@pytest.fixture
def setup(client):
    login(client)
    pid = create_project(client)
    assert (
        client.patch(
            f"/api/v1/projects/{pid}",
            json={"environments": ["development", "production"]},
            headers=write_headers(client),
        ).status_code
        == 200
    )
    token = credential(client, pid, ["scan:submit", "scan:evaluate", "sbom:submit"])["token"]
    return pid, {"Authorization": "Bearer " + token}


def ingest(client, setup, mode):
    pid, auth = setup
    res = client.post(endpoint(pid), json=evidence(mode), headers=auth)
    assert res.status_code == 201, res.text
    return res.json()["id"]


def release(**changes):
    payload = {
        "environment": "development",
        "commit_sha": "a" * 40,
        "branch": "main",
        "archive_sha256": "b" * 64,
        "image_reference": None,
    }
    payload.update(changes)
    return payload


def path(pid, sid):
    return f"{endpoint(pid)}/{sid}/gate-decisions"


def evaluate(client, setup, sid, payload=None):
    pid, auth = setup
    res = client.post(
        path(pid, sid).replace("/api/v1/", "/api/v1/integrations/"),
        json=payload or release(),
        headers=auth,
    )
    assert res.status_code == 201, res.text
    return res.json()


@pytest.mark.parametrize(
    ("mode", "decision"),
    [("clean", "PASS"), ("high", "WARN"), ("all", "BLOCK"), ("partial", "BLOCK")],
)
def test_decisions(client, setup, mode, decision):
    pid, _ = setup
    sid = ingest(client, setup, mode)
    result = evaluate(client, setup, sid)
    assert result["decision"] == decision
    codes = {r["code"] for r in result["reasons"]}
    if mode == "all":
        assert {"secret_detected", "critical_finding"} <= codes
    if mode == "partial":
        assert "incomplete_scan" in codes
    assert client.get(f"{path(pid, sid)}/{result['id']}").json()["decision"] == decision
    again = evaluate(client, setup, sid)
    assert again["id"] != result["id"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"commit_sha": "d" * 40}, "source_identity_mismatch"),
        ({"branch": "other"}, "source_identity_mismatch"),
        ({"archive_sha256": "d" * 64}, "image_identity_mismatch"),
        ({"archive_sha256": None}, "missing_image_identity"),
        ({"environment": "production", "branch": "other"}, "production_branch_mismatch"),
    ],
)
def test_identity_binding(client, setup, change, reason):
    sid = ingest(client, setup, "clean")
    result = evaluate(client, setup, sid, release(**change))
    assert result["decision"] == "BLOCK"
    assert reason in {r["code"] for r in result["reasons"]}


def test_production_container_is_mandatory(client, setup):
    pid, _ = setup
    sid = ingest(client, setup, "no_container")
    assert evaluate(client, setup, sid, release(archive_sha256=None))["decision"] == "PASS"
    res = client.post(
        f"/api/v1/projects/{pid}/gate-policies/production",
        json={
            "expected_version": 0,
            "warn_at": 90,
            "block_at": 100,
            "max_age_hours": 168,
            "require_container": False,
        },
        headers=write_headers(client),
    )
    assert res.status_code == 201
    assert (
        evaluate(client, setup, sid, release(environment="production", archive_sha256=None))[
            "decision"
        ]
        == "BLOCK"
    )


def test_stale_and_future(client, setup, engine):
    sid = ingest(client, setup, "clean")
    for stamp in (now() - timedelta(days=8), now() + timedelta(hours=1)):
        with Session(engine) as db:
            scan = db.get(ScanRun, UUID(sid))
            scan.finished_at = stamp
            db.commit()
        result = evaluate(client, setup, sid)
        assert result["decision"] == "BLOCK"
        assert "stale_or_future_evidence" in {r["code"] for r in result["reasons"]}


def test_policy_versions_and_exceptions(client, setup, engine):
    pid, _ = setup
    sid = ingest(client, setup, "high")
    policy = f"/api/v1/projects/{pid}/gate-policies/development"
    assert client.get(policy).json()["version"] == 0
    rules = {"expected_version": 0, "warn_at": 45, "block_at": 60, "max_age_hours": 24}
    assert client.post(policy, json=rules, headers=write_headers(client)).status_code == 201
    assert client.post(policy, json=rules, headers=write_headers(client)).status_code == 409
    blocked = evaluate(client, setup, sid)
    assert blocked["decision"] == "BLOCK"
    finding = client.get(f"{endpoint(pid)}/{sid}/findings").json()[0]
    exc_path = f"{endpoint(pid)}/{sid}/gate-exceptions"
    payload = {
        "environment": "development",
        "finding_id": finding["id"],
        "justification": "Synthetic test exception",
        "expires_in_hours": 1,
    }
    new = client.post(exc_path, json=payload, headers=write_headers(client))
    assert new.status_code == 201, new.text
    exception = new.json()
    waived = evaluate(client, setup, sid)
    assert waived["decision"] == "WARN"
    assert waived["reasons"][0]["applied_exception_ids"] == [exception["id"]]
    with Session(engine) as db:
        row = db.get(GateException, UUID(exception["id"]))
        row.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert evaluate(client, setup, sid)["decision"] == "BLOCK"
    refreshed = client.post(exc_path, json=payload, headers=write_headers(client))
    assert refreshed.status_code == 201
    assert (
        client.delete(
            f"{exc_path}/{refreshed.json()['id']}", headers=write_headers(client)
        ).status_code
        == 204
    )
    assert evaluate(client, setup, sid)["decision"] == "BLOCK"
    assert client.post(exc_path, json=payload, headers=write_headers(client)).status_code == 201
    assert (
        client.post(
            policy, json={**rules, "expected_version": 1}, headers=write_headers(client)
        ).status_code
        == 201
    )
    assert evaluate(client, setup, sid)["decision"] == "BLOCK"
    assert len(client.get(policy + "/versions").json()) == 2
    assert client.get(f"{path(pid, sid)}/{blocked['id']}").json()["policy_version"] == 1


def test_protected_findings_and_scope(client, setup, engine):
    pid, auth = setup
    sid = ingest(client, setup, "all")
    other = create_project(client, "Other")
    route = path(pid, sid).replace("/api/v1/", "/api/v1/integrations/")
    assert client.post(route, json=release()).status_code == 401
    token = credential(client, pid)["token"]
    assert (
        client.post(route, json=release(), headers={"Authorization": "Bearer " + token}).status_code
        == 403
    )
    assert client.post(route.replace(pid, other), json=release(), headers=auth).status_code == 403
    findings = client.get(f"{endpoint(pid)}/{sid}/findings").json()
    for finding in findings:
        if finding["severity"] == "critical" or finding["category"] == "gitleaks:secrets":
            assert (
                client.post(
                    f"{endpoint(pid)}/{sid}/gate-exceptions",
                    json={
                        "environment": "development",
                        "finding_id": finding["id"],
                        "justification": "Cannot waive hard blocking findings",
                        "expires_in_hours": 1,
                    },
                    headers=write_headers(client),
                ).status_code
                == 422
            )
    assert evaluate(client, setup, sid)["decision"] == "BLOCK"
    assert client.get(path(other, sid)).status_code == 404
    uid = user_id(client, "developer")
    assert member(client, pid, uid).status_code == 204
    login(client, "developer")
    assert client.get(path(pid, sid)).status_code == 200
    assert (
        client.post(
            f"/api/v1/projects/{pid}/gate-policies/development",
            json={"expected_version": 0, "warn_at": 50, "block_at": 90, "max_age_hours": 24},
            headers=write_headers(client),
        ).status_code
        == 403
    )
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(GateDecision)) == 1
