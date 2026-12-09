"""FastAPI application factory.

Run locally:
    uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

Interactive API documentation is available at /docs and /redoc.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .ai.analyzer import AnalysisService
from .ai.retrieval import KnowledgeBase, KnowledgeBaseError
from .api import findings, monitoring, scans, system
from .config import Settings, get_settings
from .database import Database
from .services.monitoring import MonitoringService
from .services.scan_service import ScanService

APP_VERSION = "1.0.0"


def configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )


def create_app(settings: Settings | None = None, zap_factory=None, provider=None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)

    database = Database(settings.sqlalchemy_url)
    database.create_all()

    knowledge_base = KnowledgeBase(settings.knowledge_base_path)
    analysis_service = AnalysisService(settings, knowledge_base, provider=provider)
    scan_service = ScanService(settings, database, analysis_service, zap_factory=zap_factory)
    monitoring_service = MonitoringService(settings, database, scan_service)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logging.getLogger(__name__).info(
            "Starting %s (env=%s, lab_mode=%s, ai_enabled=%s)",
            settings.app_name,
            settings.environment,
            settings.lab_network_mode,
            settings.ai_enabled,
        )
        if settings.environment != "test":
            monitoring_service.start()
        yield
        monitoring_service.shutdown()
        scan_service.shutdown()
        database.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=APP_VERSION,
        description=(
            "SENTINELAI — universal LLM-assisted automated web application security scanner. "
            "Passive, scope-restricted assessment of explicitly authorised targets with attack-surface "
            "intelligence, continuous monitoring, professional reports and human-reviewed AI remediation."
        ),
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.db = database
    app.state.kb = knowledge_base
    app.state.analysis = analysis_service
    app.state.scans = scan_service
    app.state.monitoring = monitoring_service

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    @app.middleware("http")
    async def add_defensive_headers(request: Request, call_next):
        # The SPA is served by nginx with its own policy; these headers cover
        # direct API access (for example during native development) and the
        # JSON error responses the middleware stack produces.
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(system.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(monitoring.router)

    @app.exception_handler(KnowledgeBaseError)
    async def _kb_error(_request: Request, exc: KnowledgeBaseError):  # pragma: no cover
        return JSONResponse(status_code=500, content={"detail": str(exc)})

    @app.get("/", include_in_schema=False)
    def root() -> dict:
        return {
            "name": settings.app_name,
            "version": APP_VERSION,
            "docs": "/docs",
            "health": "/api/health",
            "dashboard": "/api/dashboard",
        }

    return app


app = create_app()
