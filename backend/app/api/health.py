from pathlib import Path
from typing import Literal

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import APIRouter, Request, Response
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

router = APIRouter()


class HealthStatus(BaseModel):
    status: Literal["ok", "not_ready"]


def schema_heads() -> set[str]:
    config = Config()
    config.set_main_option(
        "script_location", str(Path(__file__).resolve().parents[2] / "migrations")
    )
    return set(ScriptDirectory.from_config(config).get_heads())


@router.get("/health", response_model=HealthStatus)
def health() -> HealthStatus:
    return HealthStatus(status="ok")


@router.get("/ready", response_model=HealthStatus, responses={503: {"model": HealthStatus}})
def ready(request: Request, response: Response) -> HealthStatus:
    try:
        with request.app.state.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            current = set(MigrationContext.configure(connection).get_current_heads())
        if current == request.app.state.schema_heads:
            return HealthStatus(status="ok")
    except SQLAlchemyError:
        pass  # Do not expose the driver error or connection details to clients.
    response.status_code = 503
    return HealthStatus(status="not_ready")
