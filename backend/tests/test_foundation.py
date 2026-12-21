from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app
from app.models import Project


def test_health_and_headers(settings, engine):
    with TestClient(create_app(settings, engine)) as client:
        response = client.get("/health")
        assert response.json() == {"status": "ok"}
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["cache-control"] == "no-store"


def test_ready_after_migration(settings, engine):
    with TestClient(create_app(settings, engine)) as client:
        assert client.get("/ready").status_code == 200
        assert client.get("/api/v1/ready").json() == {"status": "ok"}


def test_readiness_fails_for_unmigrated_db(settings, tmp_path):
    empty = create_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    with TestClient(create_app(settings, empty)) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 503
        assert client.get("/ready").json() == {"status": "not_ready"}


def test_readiness_fails_without_connection(settings, tmp_path):
    inaccessible = create_engine(f"sqlite:///{tmp_path / 'absent' / 'db'}")
    with TestClient(create_app(settings, inaccessible)) as client:
        response = client.get("/ready")
        assert response.status_code == 503
        assert response.json() == {"status": "not_ready"}


def test_project_persistence(engine):
    with Session(engine) as session:
        project = Project(name="Synthetic project", description="Local test fixture")
        session.add(project)
        session.commit()
        assert project.id is not None
    with Session(engine) as session:
        assert session.scalars(select(Project)).one().name == "Synthetic project"


def test_migrations_roundtrip(engine):
    with engine.begin() as connection:
        cfg = Config("alembic.ini")
        cfg.attributes["connection"] = connection
        command.downgrade(cfg, "base")
        assert "projects" not in inspect(connection).get_table_names()
        command.upgrade(cfg, "head")
        assert "projects" in inspect(connection).get_table_names()
        command.check(cfg)


def test_database_url_encodes_password():
    settings = Settings(db_password="test@:/?")  # type: ignore[arg-type]
    assert settings.database_url().password == "test@:/?"
    assert "test@:/?" not in str(settings.database_url())
