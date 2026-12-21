# ruff: noqa: F811
from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy.orm import Session
from test_gate import evidence, ingest, setup  # noqa: F401
from test_identity import client, create_project, login, member, user_id, write_headers  # noqa: F401
from test_sbom import payload, routes
from test_scans import endpoint, mutate

from app.auth.security import now
from app.models import ScanRun


def test_policy_preview_is_read_only_and_protected(client, setup):
    pid, _ = setup
    sid = ingest(client, setup, "all")
    base = f"/api/v1/projects/{pid}/gate-policies/development"
    data = dict(scan_id=sid, expected_version=0, warn_at=65, block_at=85, max_age_hours=72)
    response = client.post(base + "/preview", json=data, headers=write_headers(client))
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["policy_version"] == 1
    assert client.get(base).json()["version"] == 0
    assert client.get(f"/api/v1/projects/{pid}/scans/{sid}/gate-decisions").json() == []
    assert client.post(base + "/preview", json=data).status_code == 403
    assert (
        client.post(
            base + "/preview", json={**data, "expected_version": 1}, headers=write_headers(client)
        ).status_code
        == 409
    )
    assert (
        client.post(
            base + "/preview", json={**data, "warn_at": 99}, headers=write_headers(client)
        ).status_code
        == 422
    )
    other = create_project(client, "Other")
    assert (
        client.post(
            f"/api/v1/projects/{other}/gate-policies/development/preview",
            json=data,
            headers=write_headers(client),
        ).status_code
        == 404
    )
    member(client, pid, user_id(client, "auditor"))
    login(client, "auditor")
    assert (
        client.post(base + "/preview", json=data, headers=write_headers(client)).status_code == 403
    )


def test_history_and_audit_scope(client, setup):
    pid, auth = setup
    first = ingest(client, setup, "all")
    body = evidence("all")
    mutate(body, lambda m: m.update(run_id=str(uuid4())))
    second_response = client.post(endpoint(pid), json=body, headers=auth)
    assert second_response.status_code == 201, second_response.text
    second = second_response.json()["id"]
    base = f"/api/v1/projects/{pid}/scans/{second}/findings"
    finding = client.get(base).json()[0]
    path = base + f"/{finding['id']}/history"
    assert {r["scan_id"] for r in client.get(path).json()} == {first, second}
    assert len(client.get(path, params={"limit": 1}).json()) == 1
    assert client.get(base + f"/{uuid4()}/history").status_code == 404
    results = client.get(
        "/api/v1/audit-events",
        params={
            "project_id": pid,
            "action": "project.created",
            "outcome": "success",
        },
    ).json()
    assert len(results) == 1 and results[0]["action"] == "project.created"
    member(client, pid, user_id(client, "auditor"))
    login(client, "auditor")
    assert client.get(path).status_code == 200
    assert client.get("/api/v1/audit-events").status_code == 403
    assert client.get("/api/v1/audit-events", params={"project_id": pid}).status_code == 200
    login(client, "developer")
    assert client.get(path).status_code == 404
    assert client.get("/api/v1/audit-events", params={"project_id": pid}).status_code == 403


def test_inventory_changes(client, setup, engine):
    pid, auth = setup
    first = ingest(client, setup, "all")
    read, write = routes(pid, first)
    original = client.post(write, headers=auth, json=payload())
    assert original.status_code == 201, original.text
    assert client.get(f"{read}/{original.json()['id']}/changes").json()["baseline_scan_id"] is None
    body = evidence("all")
    mutate(body, lambda m: m.update(run_id=str(uuid4())))
    response = client.post(endpoint(pid), json=body, headers=auth)
    assert response.status_code == 201, response.text
    second = response.json()["id"]
    with Session(engine) as db:
        db.get(ScanRun, UUID(first)).created_at = now() - timedelta(hours=1)
        db.commit()
    read, write = routes(pid, second)
    response = client.post(write, headers=auth, json=payload(empty=True))
    assert response.status_code == 201, response.text
    path = f"{read}/{response.json()['id']}/changes"
    changes = client.get(path, params={"kind": "removed", "limit": 1}).json()
    assert changes["baseline_scan_id"] == first
    assert changes["added_count"] == 0 and changes["removed_count"] == 2
    assert len(changes["rows"]) == 1
    login(client, "auditor")
    assert client.get(path).status_code == 404
