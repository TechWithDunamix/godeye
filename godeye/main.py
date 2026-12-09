"""The GodEye central service: ``uvicorn godeye.main:app`` (or ``sillo dev``). Migrations run as a release step, never at start."""

from __future__ import annotations

from sillo import HttpContext, SilloApp, json
from sillo.cache import MemoryCache, RedisCache, configure_cache
from sillo.openapi.ui import ReDoc, Swagger
from sillo.record import DatabaseConfig, Record
from sillo.work.scheduler import Scheduler, SchedulerManager
from tortoise import connections

from godeye import VERSION
from godeye.agents.api import router as agents_router
from godeye.alerts.api import router as alerts_router
from godeye.analytics.api import router as analytics_router
from godeye.background import tasks
from godeye.config import Settings
from godeye.core import docs, errors
from godeye.ingest.api import router as ingest_router
from godeye.login.api import router as login_router
from godeye.telemetry import api as telemetry_api  # noqa: F401 - adds the per-agent telemetry routes to the agents router

MODEL_MODULES = ("godeye.models",)


def create_app(settings: Settings | None = None) -> SilloApp:
    settings = settings or Settings()
    app = SilloApp(
        title="GodEye",
        version=VERSION,
        description="Telemetry, security monitoring and agent management for distributed open-appsec WAF installations.",
        docs=[Swagger(path="/docs"), ReDoc(path="/redoc")],
        debug=settings.debug,
        strict_validation=True,
        trailing_slash="ignore",
    )
    app.state["godeye.settings"] = settings
    docs.install(app)
    # Analytics answers are cached briefly; Redis shares them between workers when it's configured.
    configure_cache(
        RedisCache(url=settings.redis_url, namespace="godeye", default_ttl=30)
        if settings.redis_url
        else MemoryCache(default_ttl=30)
    )
    errors.install(app)
    database = app.install(
        Record(
            DatabaseConfig(url=settings.database_url, generate_schemas=settings.generate_schemas),
            model_modules=MODEL_MODULES,
        )
    )
    database.set_migrations("godeye.migrations")
    app.mount_router(agents_router)
    app.mount_router(ingest_router)
    app.mount_router(analytics_router)
    app.mount_router(alerts_router)
    app.mount_router(login_router)
    # One process runs the schedule: in-app when asked (a single process), else `sillo schedule:run` on its own.
    if settings.run_scheduler:
        app.install(Scheduler())
    else:
        app.state["scheduler"] = SchedulerManager()
    tasks.register(app)

    @app.get("/healthz", summary="Liveness and database reachability (no auth: for load balancers)", tags=["service"])
    async def healthz(ctx: HttpContext):
        try:
            await connections.get("default").execute_query("SELECT 1")
        except Exception:  # noqa: BLE001 - any failure means not ready
            return json({"status": "unavailable", "database": False}, status_code=503)
        return {"status": "ok", "database": True, "version": VERSION}

    return app


app = create_app()
