# ruff: noqa: F811
from itertools import product

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from test_identity import (
    client,  # noqa: F401
    create_project,
    credential,
    login,
    member,
    user_id,
    write_headers,
)
from test_scans import bundle, encode, endpoint, mutate

from app.models import Finding, FindingRisk, RiskAssessment, ScanRun
from app.risk.scoring import (
    CRITICALITY,
    ENVIRONMENT,
    EXPOSURE,
    Context,
    coverage,
    level,
    score_finding,
)

BASE = Context("medium", "internal", "development")


@pytest.mark.parametrize(
    ("severity", "cvss", "expected", "basis"),
    [
        ("critical", 9.8, 80, "reported_cvss"),
        ("high", None, 67, "severity_fallback"),
        ("medium", 2.0, 50, "severity_floor"),
        ("unknown", None, 53, "unknown_fallback"),
        ("unknown", 0.0, 11, "reported_cvss"),
        ("info", None, 11, "severity_fallback"),
    ],
)
def test_golden_scores(severity, cvss, expected, basis):
    output = score_finding(severity, cvss, BASE)
    assert output.score == expected
    assert output.rationale["technical_basis"] == basis
    assert (
        abs(sum(output.rationale["contributions"].values()) - output.rationale["unrounded_score"])
        < 1e-8
    )
    assert output.estimated == (cvss is None or severity == "unknown")


@pytest.mark.parametrize(
    ("number", "expected"),
    [
        (0, "info"),
        (14, "info"),
        (15, "low"),
        (39, "low"),
        (40, "medium"),
        (64, "medium"),
        (65, "high"),
        (84, "high"),
        (85, "critical"),
        (100, "critical"),
    ],
)
def test_thresholds(number, expected):
    assert level(number) == expected


@pytest.mark.parametrize("invalid", [-0.1, 10.1, float("inf"), float("nan")])
def test_invalid_cvss(invalid):
    with pytest.raises(ValueError):
        score_finding("high", invalid, BASE)


def test_bounds_and_monotonicity():
    for c, e, env in product(CRITICALITY, EXPOSURE, ENVIRONMENT):
        context = Context(c, e, env)
        scores = [score_finding("unknown", i / 10, context).score for i in range(101)]
        assert scores == sorted(scores)
        assert all(0 <= score <= 100 for score in scores)
    for severity in ("info", "low", "medium", "high", "critical", "unknown"):
        low = score_finding(severity, None, Context("low", "internal", "development"))
        high = score_finding(severity, None, Context("critical", "internet-facing", "production"))
        assert high.score > low.score
    assert (
        score_finding("critical", 10, Context("critical", "internet-facing", "production")).score
        == 100
    )


def test_coverage():
    assert coverage([], "complete")[0] == "limited"
    assert coverage([], "error")[0] == "partial"
    assert (
        coverage([{"kind": "semgrep:sast", "status": "timeout"}], "error")[1]["semgrep:sast"]
        == "timeout"
    )


@pytest.fixture
def scan(client):
    login(client)
    pid = create_project(client)
    auth = {"Authorization": "Bearer " + credential(client, pid)["token"]}
    response = client.post(endpoint(pid), json=bundle(), headers=auth)
    assert response.status_code == 201, response.text
    return pid, response.json()["id"]


def path(pid, sid):
    return f"{endpoint(pid)}/{sid}/risk-assessments"


def test_snapshot_replay_and_priority(client, scan, engine):
    pid, sid = scan
    route = path(pid, sid)
    response = client.post(
        route, json={"environment": "development"}, headers=write_headers(client)
    )
    assert response.status_code == 201, response.text
    first = response.json()
    assert first["risk_score"] == 80 and first["risk_level"] == "high"
    assert first["finding_count"] == 5
    assert first["estimated_count"] == 3
    assert first["evidence_state"] == "collected"
    again = client.post(route, json={"environment": "development"}, headers=write_headers(client))
    assert again.status_code == 200 and again.json()["id"] == first["id"]
    assert client.get(f"{route}/{first['id']}").json()["id"] == first["id"]
    rows = client.get(f"{route}/{first['id']}/findings").json()
    assert len(rows) == 5 and [r["score"] for r in rows] == sorted(
        [r["score"] for r in rows], reverse=True
    )
    assert rows[0]["finding"]["severity"] == "critical"
    assert len(client.get(f"{route}/{first['id']}/findings?limit=2&offset=2").json()) == 2
    assert (
        client.patch(
            f"/api/v1/projects/{pid}",
            json={
                "criticality": "critical",
                "exposure": "internet-facing",
                "environments": ["development", "production"],
            },
            headers=write_headers(client),
        ).status_code
        == 200
    )
    new = client.post(route, json={"environment": "production"}, headers=write_headers(client))
    assert new.status_code == 201 and new.json()["risk_score"] == 99
    assert new.json()["id"] != first["id"]
    assert client.get(f"{route}/{first['id']}").json()["risk_score"] == 80
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(RiskAssessment)) == 2
        assert db.scalar(select(func.count()).select_from(FindingRisk)) == 10
        assert db.scalar(select(func.count()).select_from(Finding)) == 5


def test_authorization_and_context(client, scan):
    pid, sid = scan
    route = path(pid, sid)
    assert (
        client.post(
            route, json={"environment": "production"}, headers=write_headers(client)
        ).status_code
        == 422
    )
    assert (
        client.post(
            route,
            json={"environment": "development", "criticality": "low"},
            headers=write_headers(client),
        ).status_code
        == 422
    )
    assert client.post(route, json={"environment": "development"}).status_code == 403
    token = credential(client, pid, ["scan:evaluate"])["token"]
    wrong = credential(client, pid)["token"]
    integration_route = route.replace("/api/v1/", "/api/v1/integrations/")
    payload = {"environment": "development"}
    assert (
        client.post(
            integration_route, json=payload, headers={"Authorization": "Bearer " + wrong}
        ).status_code
        == 403
    )
    assert (
        client.post(
            integration_route, json=payload, headers={"Authorization": "Bearer " + token}
        ).status_code
        == 201
    )
    other = create_project(client, "Other")
    other_route = path(other, sid).replace("/api/v1/", "/api/v1/integrations/")
    assert (
        client.post(
            other_route, json=payload, headers={"Authorization": "Bearer " + token}
        ).status_code
        == 403
    )
    assert client.get(path(other, sid)).status_code == 404
    for role in ("developer", "analyst", "auditor"):
        assert member(client, pid, user_id(client, role)).status_code == 204
    login(client, "developer")
    assert client.get(route).status_code == 200
    assert client.post(route, json=payload, headers=write_headers(client)).status_code == 403
    login(client, "auditor")
    assert client.get(route).status_code == 200
    assert client.post(route, json=payload, headers=write_headers(client)).status_code == 403
    login(client, "analyst")
    assert client.post(route, json=payload, headers=write_headers(client)).status_code == 200
    assert client.get(path(other, sid)).status_code == 404


@pytest.mark.parametrize(
    ("mode", "state", "expected"),
    [
        ("full", "collected", 0),
        ("limited", "limited", None),
        ("failed", "partial", None),
    ],
)
def test_empty_evidence_not_approval(client, mode, state, expected):
    login(client)
    pid = create_project(client)
    auth = {"Authorization": "Bearer " + credential(client, pid)["token"]}
    payload = bundle()

    def clean(manifest):
        selected = manifest["executions"] if mode == "full" else manifest["executions"][:1]
        manifest["executions"] = selected
        if mode != "full":
            manifest["archive_sha256"] = None
        payload["reports"].clear()
        for execution in selected:
            kind = execution["kind"]
            if mode == "failed":
                manifest["status"] = "error"
                execution.update(
                    status="timeout",
                    error_code="scanner_execution_failed",
                    exit_code=None,
                    finding_count=None,
                    report_file=None,
                    report_sha256=None,
                )
                continue
            if kind == "semgrep:sast":
                report = {"version": "1.190.0", "errors": [], "results": []}
            elif kind == "gitleaks:secrets":
                report = []
            else:
                report = {
                    "SchemaVersion": 2,
                    "ArtifactType": "container_image"
                    if kind == "trivy:container"
                    else "filesystem",
                    "Results": [],
                }
            encoded, digest = encode(report)
            payload["reports"][execution["report_file"]] = encoded
            execution.update(finding_count=0, exit_code=0, report_sha256=digest)

    mutate(payload, clean)
    sent = client.post(endpoint(pid), json=payload, headers=auth)
    assert sent.status_code == 201, sent.text
    res = client.post(
        path(pid, sent.json()["id"]),
        json={"environment": "development"},
        headers=write_headers(client),
    )
    assert res.status_code == 201, res.text
    result = res.json()
    assert result["risk_score"] == expected and result["evidence_state"] == state
    assert result["risk_level"] == ("none" if mode == "full" else "unknown")
    assert "decision" not in result


def test_archived_project_cannot_create_assessment(client, scan):
    pid, sid = scan
    assert (
        client.patch(
            f"/api/v1/projects/{pid}", json={"status": "archived"}, headers=write_headers(client)
        ).status_code
        == 200
    )
    assert (
        client.post(
            path(pid, sid), json={"environment": "development"}, headers=write_headers(client)
        ).status_code
        == 409
    )


def test_migration_preserves_scan_data(scan, engine):
    with engine.begin() as connection:
        cfg = Config("alembic.ini")
        cfg.attributes["connection"] = connection
        command.downgrade(cfg, "0003_scans")
        command.upgrade(cfg, "head")
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanRun)) == 1
        assert db.scalar(select(func.count()).select_from(Finding)) == 5


def test_partial_evidence_retains_observed_risk(client):
    login(client)
    pid = create_project(client)
    auth = {"Authorization": "Bearer " + credential(client, pid)["token"]}
    payload = bundle()

    def failed(manifest):
        manifest["status"] = "error"
        # Remove a failed source category; remaining findings still need prioritization.
        selected = manifest["executions"][0]
        payload["reports"].pop(selected["report_file"])
        selected.update(
            status="timeout",
            exit_code=None,
            finding_count=None,
            report_file=None,
            report_sha256=None,
            error_code="scanner_execution_failed",
        )

    mutate(payload, failed)
    sent = client.post(endpoint(pid), json=payload, headers=auth)
    assert sent.status_code == 201, sent.text
    route = path(pid, sent.json()["id"])
    assessed = client.post(
        route, json={"environment": "development"}, headers=write_headers(client)
    )
    assert assessed.status_code == 201, assessed.text
    result = assessed.json()
    assert result["evidence_state"] == "partial" and result["risk_score"] == 80
    assert result["coverage"]["semgrep:sast"] == "timeout"
    assert result["finding_count"] == 4


def test_assessment_cannot_be_read_under_another_scan(client, scan):
    pid, sid = scan
    assessed = client.post(
        path(pid, sid), json={"environment": "development"}, headers=write_headers(client)
    )
    assert assessed.status_code == 201
    assessment_id = assessed.json()["id"]
    auth = {"Authorization": "Bearer " + credential(client, pid)["token"]}
    second = client.post(endpoint(pid), json=bundle(), headers=auth)
    assert second.status_code == 201
    wrong = f"{path(pid, second.json()['id'])}/{assessment_id}"
    assert client.get(wrong).status_code == 404
    assert client.get(wrong + "/findings").status_code == 404
