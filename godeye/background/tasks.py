"""Scheduled work: alert evaluation every minute, retention every hour.

With several web workers, run the scheduler once, on its own (``sillo schedule:run``), not in every worker: set
GODEYE_RUN_SCHEDULER=false on the web processes (the default). For a single process, GODEYE_RUN_SCHEDULER=true runs it in-app.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from godeye.alerts import rules
from godeye.core.clock import now
from godeye.models import (
    AgentAccessToken,
    Alert,
    CollectionFailure,
    HealthSnapshot,
    IngestBatch,
    MetricRollup,
    MetricSample,
    NginxLog,
    OperationalLog,
    SecurityEvent,
)

logger = logging.getLogger("godeye.background")
#: Rows deleted per statement, so a large purge never holds one long lock
CHUNK = 5000


async def purge(model, column: str, older_than) -> int:
    removed = 0
    while True:
        ids = await model.filter(**{f"{column}__lt": older_than}).limit(CHUNK).values_list("id", flat=True)
        if not ids:
            return removed
        removed += await model.filter(id__in=list(ids)).delete()


async def retention(settings) -> dict[str, int]:
    moment = now()
    plan = [
        (MetricSample, "sampled_at", settings.retention_raw_metrics_days),
        (MetricRollup, "bucket", settings.retention_rollups_days),
        (SecurityEvent, "occurred_at", settings.retention_events_days),
        (OperationalLog, "occurred_at", settings.retention_logs_days),
        (NginxLog, "occurred_at", settings.retention_logs_days),
        (CollectionFailure, "occurred_at", settings.retention_logs_days),
        (HealthSnapshot, "sampled_at", settings.retention_health_days),
        (IngestBatch, "received_at", settings.retention_batches_days),
        (Alert, "resolved_at", settings.retention_events_days),
        (AgentAccessToken, "expires_at", 1),
    ]
    return {model.__name__: await purge(model, column, moment - timedelta(days=days)) for model, column, days in plan}


async def in_database(app, work):
    """Run ``await work()`` inside the database context the app opened at start-up.

    Requests get it from Record's middleware; scheduled jobs run outside any request, so without this every query fails with
    "No TortoiseContext is currently active".
    """
    return await app.state["record"].ensure_context(None, work)


def register(app) -> None:
    scheduler = app.state["scheduler"]
    settings = app.state["godeye.settings"]

    @scheduler.every(60)
    async def evaluate_alerts():
        result = await in_database(app, lambda: rules.evaluate(settings.offline_after_seconds))
        if result["opened"] or result["resolved"]:
            logger.info("alerts: %(opened)s opened, %(resolved)s resolved", result)

    @scheduler.every(3600)
    async def apply_retention():
        removed = {k: v for k, v in (await in_database(app, lambda: retention(settings))).items() if v}
        if removed:
            logger.info("retention removed %s", removed)
