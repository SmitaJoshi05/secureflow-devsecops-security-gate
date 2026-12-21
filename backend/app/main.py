from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import Engine
from starlette.middleware.base import RequestResponseEndpoint

from app.api import audit, auth, dashboard, gate, projects, risk, sbom, scans, users
from app.api.health import router, schema_heads
from app.core.body_limit import BodyLimit
from app.core.config import Settings
from app.core.database import build_engine


def create_app(settings: Settings, engine: Engine | None = None) -> FastAPI:
    database = engine if engine is not None else build_engine(settings.database_url())

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.engine = database
        application.state.settings = settings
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
        request.state.request_id = str(uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if settings.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @application.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not include Pydantic input values, which can contain passwords or credentials.
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    application.add_middleware(BodyLimit)
    for api in (
        auth.router,
        users.router,
        projects.router,
        audit.router,
        scans.router,
        sbom.router,
        risk.router,
        gate.router,
        dashboard.router,
    ):
        application.include_router(api, prefix="/api/v1")
    application.include_router(router)
    application.include_router(router, prefix="/api/v1", include_in_schema=False)
    return application


def app() -> FastAPI:
    """Uvicorn application factory: validate settings before starting."""
    return create_app(Settings())
