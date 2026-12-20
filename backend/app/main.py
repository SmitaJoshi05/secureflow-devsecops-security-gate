from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from sqlalchemy import Engine
from starlette.middleware.base import RequestResponseEndpoint

from app.api.health import router, schema_heads
from app.core.config import Settings
from app.core.database import build_engine


def create_app(settings: Settings, engine: Engine | None = None) -> FastAPI:
    database = engine if engine is not None else build_engine(settings.database_url())

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.engine = database
        application.state.schema_heads = schema_heads()
        try:
            yield
        finally:
            database.dispose()

    application = FastAPI(
        title="SecureFlow API",
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )

    @application.middleware("http")
    async def headers(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    application.include_router(router)
    application.include_router(router, prefix="/api/v1", include_in_schema=False)
    return application


def app() -> FastAPI:
    """Uvicorn application factory: validate settings before starting."""
    return create_app(Settings())
