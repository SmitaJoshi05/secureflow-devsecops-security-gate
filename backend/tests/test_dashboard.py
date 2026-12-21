# ruff: noqa: F811
from test_gate import evaluate, ingest, setup  # noqa: F401
from test_identity import client, create_project, login, member, user_id, write_headers  # noqa: F401
from test_scans import endpoint


def test_project_overview_scopes_latest_scan(client, setup):
    pid, _ = setup
    url = f"/api/v1/projects/{pid}/overview"
    empty = client.get(url).json()
    assert empty == {
        "total_scans": 0,
        "latest_scan": None,
        "severity_counts": {},
        "latest_assessment": None,
        "latest_decision": None,
        "decision_counts": {},
    }
    sid = ingest(client, setup, "all")
    response = client.post(
        f"{endpoint(pid)}/{sid}/risk-assessments",
        json={"environment": "development"},
        headers=write_headers(client),
    )
    assert response.status_code == 201, response.text
    result = evaluate(client, setup, sid)
    summary = client.get(url).json()
    assert summary["total_scans"] == 1
    assert summary["latest_scan"]["id"] == sid
    assert summary["severity_counts"] == {"critical": 2, "high": 2, "medium": 1}
    assert summary["latest_assessment"]["scan_id"] == sid
    assert summary["latest_decision"]["id"] == result["id"]
    assert summary["decision_counts"] == {"BLOCK": 1}
    next_sid = ingest(client, setup, "clean")
    latest = client.get(url).json()
    assert latest["total_scans"] == 2
    assert latest["latest_scan"]["id"] == next_sid
    assert latest["severity_counts"] == {}
    assert latest["latest_assessment"] is None
    assert latest["latest_decision"] is None
    other = create_project(client, "Other project")
    assert client.get(f"/api/v1/projects/{other}/overview").json() == empty
    assert member(client, pid, user_id(client, "auditor")).status_code == 204
    login(client, "auditor")
    assert client.get(url).status_code == 200
    assert client.get(f"/api/v1/projects/{other}/overview").status_code == 404


def test_search_filters_before_pagination(client, setup):
    pid, _ = setup
    sid = ingest(client, setup, "all")
    scans = endpoint(pid)
    findings = f"{scans}/{sid}/findings"
    assert len(client.get(findings, params={"severity": "critical"}).json()) == 2
    assert (
        len(client.get(findings, params={"severity": "critical", "limit": 1, "offset": 1}).json())
        == 1
    )
    assert len(client.get(findings, params={"category": "semgrep:sast", "q": "PYTHON"}).json()) == 1
    assert client.get(findings, params={"q": "%"}).json() == []
    assert len(client.get(scans, params={"status": "complete", "q": "main"}).json()) == 1
    assert client.get(scans, params={"q": "_"}).json() == []
    assert len(client.get("/api/v1/projects", params={"q": "Project A"}).json()) == 1
    assert client.get("/api/v1/projects", params={"q": "%"}).json() == []
