from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import digest, hash_password, now
from app.main import create_app
from app.models import AuditEvent, IntegrationCredential, User, UserSession

ORIGIN = "http://localhost:5173"
PASSWORD = "synthetic strong password"


@pytest.fixture
def client(settings, engine):
    with Session(engine) as db:
        for role in ("admin", "analyst", "developer", "auditor"):
            db.add(
                User(
                    email=f"{role}@example.test",
                    display_name=role,
                    role=role,
                    password_hash=hash_password(PASSWORD),
                )
            )
        db.commit()
    with TestClient(create_app(settings, engine), base_url=ORIGIN) as c:
        yield c


def login(client, role="admin"):
    result = client.post(
        "/api/v1/auth/login",
        json={"email": f"{role}@example.test", "password": PASSWORD},
        headers={"Origin": ORIGIN},
    )
    assert result.status_code == 200, result.text
    return result


def write_headers(client):
    return {"Origin": ORIGIN, "X-CSRF-Token": client.cookies["sf_csrf"]}


def create_project(client, name="Project A"):
    response = client.post("/api/v1/projects", json={"name": name}, headers=write_headers(client))
    assert response.status_code == 201, response.text
    return response.json()["id"]


def user_id(client, role):
    return next(u["id"] for u in client.get("/api/v1/users").json() if u["role"] == role)


def member(client, project, uid):
    return client.post(
        f"/api/v1/projects/{project}/members", json={"user_id": uid}, headers=write_headers(client)
    )


def credential(client, project, scopes=None):
    response = client.post(
        f"/api/v1/projects/{project}/credentials",
        json={"name": "test CI", "scopes": scopes or ["scan:submit"]},
        headers=write_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_unauthenticated_all_resources(client):
    for route in ("/auth/me", "/projects", "/users", "/audit-events", "/integrations/me"):
        assert client.get("/api/v1" + route).status_code == 401


def test_login_and_token_hashes(client, engine):
    response = login(client)
    assert "password_hash" not in response.json()
    assert "HttpOnly" in response.headers.get_list("set-cookie")[0]
    assert "SameSite=strict" in response.headers.get_list("set-cookie")[0]
    raw = client.cookies["sf_session"]
    with Session(engine) as db:
        session = db.scalar(select(UserSession))
        assert session.token_hash == digest(raw)
        assert session.token_hash != raw
        assert session.csrf_hash == digest(client.cookies["sf_csrf"])
        user = db.get(User, session.user_id)
        assert user.password_hash.startswith("$argon2id$")
    assert client.get("/api/v1/auth/me").json()["role"] == "admin"


def test_bad_credentials_do_not_enumerate_accounts(client):
    for email in ("admin@example.test", "nonexistent@example.test"):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "wrong"},
            headers={"Origin": ORIGIN},
        )
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid credentials"}


def test_login_origin_checks(client):
    payload = {"email": "admin@example.test", "password": PASSWORD}
    for headers in ({}, {"Origin": "https://untrusted.example"}):
        assert client.post("/api/v1/auth/login", json=payload, headers=headers).status_code == 403


def test_csrf_and_origin_for_mutations(client):
    login(client)
    for headers in (
        {},
        {"Origin": ORIGIN, "X-CSRF-Token": "bad"},
        {"Origin": "https://untrusted.example", "X-CSRF-Token": client.cookies["sf_csrf"]},
    ):
        assert (
            client.post("/api/v1/projects", headers=headers, json={"name": "x"}).status_code == 403
        )
    assert client.get("/api/v1/projects").json() == []
    create_project(client)


def test_logout_and_replay(client):
    login(client)
    old = client.cookies["sf_session"]
    assert client.post("/api/v1/auth/logout", headers=write_headers(client)).status_code == 204
    client.cookies.set("sf_session", old)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_session_rotation(client):
    login(client)
    old = client.cookies["sf_session"]
    login(client)
    assert client.cookies["sf_session"] != old
    client.cookies.clear()
    client.cookies.set("sf_session", old)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_session_expiry(client, engine):
    login(client)
    with Session(engine) as db:
        session = db.scalar(select(UserSession))
        session.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_database_login_throttle(client):
    for _ in range(5):
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "admin@example.test", "password": "wrong"},
                headers={"Origin": ORIGIN},
            ).status_code
            == 401
        )
    result = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.test", "password": PASSWORD},
        headers={"Origin": ORIGIN},
    )
    assert result.status_code == 429
    assert "retry-after" in result.headers


def test_user_creation_no_secret_leak(client):
    login(client)
    payload = {
        "email": "new@example.test",
        "display_name": "New",
        "role": "developer",
        "password": PASSWORD,
    }
    response = client.post("/api/v1/users", json=payload, headers=write_headers(client))
    assert response.status_code == 201
    assert PASSWORD not in response.text and "password_hash" not in response.text
    duplicate = client.post("/api/v1/users", json=payload, headers=write_headers(client))
    assert duplicate.status_code == 409
    invalid = client.post(
        "/api/v1/users", json={**payload, "password": "secret123"}, headers=write_headers(client)
    )
    assert invalid.status_code == 422 and "secret123" not in invalid.text


def test_project_membership_isolation(client):
    login(client)
    a, b = create_project(client, "A"), create_project(client, "B")
    assert member(client, a, user_id(client, "developer")).status_code == 204
    login(client, "developer")
    assert [p["id"] for p in client.get("/api/v1/projects").json()] == [a]
    assert client.get(f"/api/v1/projects/{a}").status_code == 200
    assert client.get(f"/api/v1/projects/{b}").status_code == 404
    assert client.get(f"/api/v1/projects/{uuid4()}").status_code == 404
    assert (
        client.patch(
            f"/api/v1/projects/{a}", json={"name": "unauthorized"}, headers=write_headers(client)
        ).status_code
        == 403
    )
    assert client.get("/api/v1/users").status_code == 403


@pytest.mark.parametrize("role", ["analyst", "developer", "auditor"])
def test_non_admin_writes_denied(client, role):
    login(client, role)
    assert (
        client.post(
            "/api/v1/projects", json={"name": "Denied"}, headers=write_headers(client)
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/users",
            json={
                "email": "x@example.test",
                "display_name": "x",
                "role": "admin",
                "password": PASSWORD,
            },
            headers=write_headers(client),
        ).status_code
        == 403
    )


def test_member_revocation(client):
    login(client)
    project = create_project(client)
    uid = user_id(client, "developer")
    assert member(client, project, uid).status_code == 204
    assert (
        client.delete(
            f"/api/v1/projects/{project}/members/{uid}", headers=write_headers(client)
        ).status_code
        == 204
    )
    login(client, "developer")
    assert client.get(f"/api/v1/projects/{project}").status_code == 404


def test_project_validation(client):
    login(client)
    p = create_project(client)
    for payload in (
        {"repository_url": "https://user:password@example.test/repo"},
        {"environments": ["production", "production"]},
        {"criticality": None},
        {"owner_id": str(uuid4())},
        {"unrecognized": "value"},
    ):
        result = client.patch(f"/api/v1/projects/{p}", json=payload, headers=write_headers(client))
        assert result.status_code == 422
        assert "password" not in result.text


def test_disabled_user_session_revoked(client, settings, engine):
    login(client)
    uid = user_id(client, "developer")
    with TestClient(create_app(settings, engine), base_url=ORIGIN) as other:
        login(other, "developer")
        assert (
            client.patch(
                f"/api/v1/users/{uid}", json={"active": False}, headers=write_headers(client)
            ).status_code
            == 200
        )
        assert other.get("/api/v1/auth/me").status_code == 401
        result = other.post(
            "/api/v1/auth/login",
            json={"email": "developer@example.test", "password": PASSWORD},
            headers={"Origin": ORIGIN},
        )
        assert result.status_code == 401


def test_role_change_revokes_session(client, settings, engine):
    login(client)
    uid = user_id(client, "developer")
    with TestClient(create_app(settings, engine), base_url=ORIGIN) as other:
        login(other, "developer")
        assert (
            client.patch(
                f"/api/v1/users/{uid}", json={"role": "analyst"}, headers=write_headers(client)
            ).status_code
            == 200
        )
        assert other.get("/api/v1/auth/me").status_code == 401


def test_integration_credentials_are_one_time_and_separate(client, engine):
    login(client)
    project = create_project(client)
    issued = credential(client, project)
    raw = issued["token"]
    assert raw.startswith("sfci_")
    with Session(engine) as db:
        saved = db.get(IntegrationCredential, UUID(issued["id"]))
        assert saved.token_hash == digest(raw)
    listed = client.get(f"/api/v1/projects/{project}/credentials").json()[0]
    assert "token" not in listed and "token_hash" not in listed
    assert client.get("/api/v1/integrations/me").status_code == 401
    client.cookies.clear()
    headers = {"Authorization": f"Bearer {raw}"}
    info = client.get("/api/v1/integrations/me", headers=headers)
    assert info.status_code == 200
    assert info.json()["project_id"] == project
    assert info.json()["scopes"] == ["scan:submit"]
    assert client.get("/api/v1/projects", headers=headers).status_code == 401


def test_credential_revocation_and_project_binding(client):
    login(client)
    a, b = create_project(client, "A"), create_project(client, "B")
    issued = credential(client, a)
    assert (
        client.delete(
            f"/api/v1/projects/{b}/credentials/{issued['id']}", headers=write_headers(client)
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"/api/v1/projects/{a}/credentials/{issued['id']}", headers=write_headers(client)
        ).status_code
        == 204
    )
    assert (
        client.get(
            "/api/v1/integrations/me", headers={"Authorization": "Bearer " + issued["token"]}
        ).status_code
        == 401
    )


def test_integration_expiration_and_archive(client, engine):
    login(client)
    a = create_project(client)
    issued = credential(client, a)
    with Session(engine) as db:
        record = db.get(IntegrationCredential, UUID(issued["id"]))
        record.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert (
        client.get(
            "/api/v1/integrations/me", headers={"Authorization": "Bearer " + issued["token"]}
        ).status_code
        == 401
    )
    current = credential(client, a)
    assert (
        client.patch(
            f"/api/v1/projects/{a}", json={"status": "archived"}, headers=write_headers(client)
        ).status_code
        == 200
    )
    assert (
        client.get(
            "/api/v1/integrations/me", headers={"Authorization": "Bearer " + current["token"]}
        ).status_code
        == 401
    )


def test_audit_scope_and_sanitization(client, engine):
    login(client)
    a, b = create_project(client, "A"), create_project(client, "B")
    assert member(client, a, user_id(client, "auditor")).status_code == 204
    data = client.get("/api/v1/audit-events").json()
    assert any(event["action"] == "auth.login" for event in data)
    assert PASSWORD not in str(data) and client.cookies["sf_session"] not in str(data)
    login(client, "auditor")
    assert client.get("/api/v1/audit-events").status_code == 403
    response = client.get(f"/api/v1/audit-events?project_id={a}")
    assert response.status_code == 200
    assert all(event["project_id"] == a for event in response.json())
    assert client.get(f"/api/v1/audit-events?project_id={b}").status_code == 404
    with Session(engine) as db:
        assert db.scalar(
            select(AuditEvent).where(AuditEvent.action == "authorization.project_denied")
        )


def test_request_body_limit(client):
    response = client.post("/api/v1/auth/login", content=b"x" * 65537, headers={"Origin": ORIGIN})
    assert response.status_code == 413


def test_integration_scope_guard(client, engine):
    from fastapi import HTTPException, Request

    from app.auth.access import require_integration_scope

    login(client)
    a, b = create_project(client, "A"), create_project(client, "B")
    issued = credential(client, a)
    request = Request({"type": "http", "method": "POST", "headers": []})
    request.state.request_id = str(uuid4())
    with Session(engine) as db:
        record = db.get(IntegrationCredential, UUID(issued["id"]))
        require_integration_scope(record, UUID(a), "scan:submit", db, request)
        for project, scope in ((UUID(b), "scan:submit"), (UUID(a), "scan:evaluate")):
            with pytest.raises(HTTPException) as failure:
                require_integration_scope(record, project, scope, db, request)
            assert failure.value.status_code == 403


def test_upgrade_preserves_project(engine):
    from alembic import command
    from alembic.config import Config

    from app.models import Project

    with Session(engine) as db:
        project = Project(name="Existing phase 2 project")
        db.add(project)
        db.commit()
        project_id = project.id
    with engine.begin() as connection:
        cfg = Config("alembic.ini")
        cfg.attributes["connection"] = connection
        command.downgrade(cfg, "0001_initial_projects")
        command.upgrade(cfg, "head")
        command.check(cfg)
    with Session(engine) as db:
        after = db.get(Project, project_id)
        assert after.name == "Existing phase 2 project"
        assert after.criticality == "medium"


def test_https_cookies_use_secure_host_prefix(settings, engine):
    secure_settings = settings.model_copy(update={"app_origin": "https://secureflow.example.test"})
    with Session(engine) as db:
        db.add(
            User(
                email="admin@example.test",
                display_name="Admin",
                role="admin",
                password_hash=hash_password(PASSWORD),
            )
        )
        db.commit()
    with TestClient(
        create_app(secure_settings, engine), base_url="https://secureflow.example.test"
    ) as client:
        result = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@example.test", "password": PASSWORD},
            headers={"Origin": "https://secureflow.example.test"},
        )
        assert result.status_code == 200
        cookies = result.headers.get_list("set-cookie")
        assert cookies[0].startswith("__Host-sf_session=")
        assert "Secure" in cookies[0] and "HttpOnly" in cookies[0]
        assert cookies[1].startswith("__Host-sf_csrf=")
        assert client.get("/api/v1/auth/me").status_code == 200
        assert (
            client.post(
                "/api/v1/auth/logout",
                headers={
                    "Origin": "https://secureflow.example.test",
                    "X-CSRF-Token": client.cookies["__Host-sf_csrf"],
                },
            ).status_code
            == 204
        )
