# ruff: noqa: F401, F811
import base64
import json
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session
from test_gate import ingest, setup
from test_identity import client, create_project, credential, login, write_headers
from test_sbom import payload, routes
from test_scans import bundle, encode, endpoint, mutate

from app.auth.access import require_integration_scope
from app.auth.security import now
from app.models import IntegrationCredential
from app.scanning.normalize import normalize_bundle
from app.schemas.scans import Bundle


def bearer(token):
    return {"Authorization": "Bearer " + token["token"]}


def test_sbom_dedicated_scope_and_size(client, setup):
    pid, _ = setup
    sid = ingest(client, setup, "clean")
    _, write = routes(pid, sid)
    scan_only = bearer(credential(client, pid, ["scan:submit"]))
    sbom_only = bearer(credential(client, pid, ["sbom:submit"]))
    assert client.post(write, headers=scan_only, json=payload()).status_code == 403
    assert client.post(endpoint(pid), headers=sbom_only, json=bundle()).status_code == 403
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
        "metadata": {"description": "x" * 100_000},
    }
    encoded, checksum = encode(document)
    assert (
        client.post(
            write, headers=sbom_only, json={**payload(), "document": encoded, "sha256": checksum}
        ).status_code
        == 201
    )
    assert (
        client.post(write, headers=sbom_only, content=b"x" * (8 * 1024 * 1024 + 1)).status_code
        == 413
    )


def test_sbom_rejects_ambiguous_and_deep_json(client, setup):
    pid, auth = setup
    _, write = routes(pid, ingest(client, setup, "clean"))
    headers = {**auth, "Content-Type": "application/json"}
    for raw in ('{"format":"cyclonedx","format":"spdx"}', "[" * 2000 + "]" * 2000):
        res = client.post(write, headers=headers, content=raw)
        assert res.status_code == 422
        assert res.json() == {"detail": "Invalid inventory"}


def test_archive_revokes_without_reactivation(client):
    login(client)
    pid = create_project(client)
    old = bearer(credential(client, pid))
    for status in ("archived", "active"):
        assert (
            client.patch(
                f"/api/v1/projects/{pid}", json={"status": status}, headers=write_headers(client)
            ).status_code
            == 200
        )
    assert client.get("/api/v1/integrations/me", headers=old).status_code == 401
    assert (
        client.get("/api/v1/integrations/me", headers=bearer(credential(client, pid))).status_code
        == 200
    )


def test_scope_guard_rechecks_stale_credential(client, engine):
    login(client)
    pid = create_project(client)
    issued = credential(client, pid)
    req = Request({"type": "http", "method": "POST", "headers": []})
    req.state.request_id = str(uuid4())
    with Session(engine, expire_on_commit=False) as stale:
        record = stale.get(IntegrationCredential, UUID(issued["id"]))
        stale.commit()
        with Session(engine) as current:
            current.get(IntegrationCredential, UUID(issued["id"])).revoked_at = now()
            current.commit()
        with pytest.raises(HTTPException) as failure:
            require_integration_scope(record, UUID(pid), "scan:submit", stale, req)
        assert failure.value.status_code == 401


@pytest.mark.parametrize(
    "levels,expected",
    [
        (("ERROR", "unrecognized"), "unknown"),
        (("unrecognized", "ERROR"), "unknown"),
        (("CRITICAL", "unrecognized"), "critical"),
    ],
)
def test_conflicting_scanner_severity(levels, expected):
    b = bundle()
    name = "semgrep-sast.json"
    report = json.loads(base64.b64decode(b["reports"][name]))
    for row, level in zip(report["results"], levels, strict=True):
        row["extra"]["severity"] = level
    b["reports"][name], checksum = encode(report)
    mutate(b, lambda m: m["executions"][0].update(report_sha256=checksum))
    result = normalize_bundle(Bundle.model_validate(b))
    assert (
        next(r for r in result.findings if r["category"] == "semgrep:sast")["severity"] == expected
    )


def test_null_characters_rejected(client):
    login(client)
    response = client.post(
        "/api/v1/projects", headers=write_headers(client), json={"name": "bad\x00name"}
    )
    assert response.status_code == 422
