import os

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, inspect, make_url

from app.core.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(db_password="test-only")  # type: ignore[arg-type]


@pytest.fixture
def engine(tmp_path) -> Engine:
    # PostgreSQL integration CI sets TEST_DATABASE_URL to a disposable database.
    url = os.environ.get("TEST_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    parsed = make_url(url)
    if os.environ.get("TEST_DATABASE_URL") and (
        parsed.get_backend_name() != "postgresql"
        or not parsed.database
        or not parsed.database.endswith("_test")
    ):
        pytest.fail("TEST_DATABASE_URL must be a disposable PostgreSQL database ending in _test")
    database = create_engine(parsed)
    with database.begin() as connection:
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        if set(inspect(connection).get_table_names()) - {"alembic_version"}:
            pytest.fail("Refusing to migrate a nonempty test database")
        command.upgrade(config, "head")
    try:
        yield database
    finally:
        with database.begin() as connection:
            config = Config("alembic.ini")
            config.attributes["connection"] = connection
            command.downgrade(config, "base")
        database.dispose()
