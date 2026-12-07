"""What Nobus reads about one agent: /api/v1/agents/{id}/… (health, heartbeat, activity, delivery, metrics, events, logs)."""

from __future__ import annotations

from datetime import timedelta

from sillo import Depend, HttpContext, Query
from tortoise.expressions import Q

from godeye.agents import service as agents
from godeye.agents.api import router
from godeye.core.auth import settings_of
from godeye.core.clock import iso, now
from godeye.core.errors import ApiError
from godeye.core.paging import page_params, paged, range_params
from godeye.models import (
    Alert,
    CollectionFailure,
    HealthSnapshot,
    IngestBatch,
    MetricRollup,
    MetricSample,
    MetricSeries,
    NginxLog,
    OperationalLog,
    SecurityEvent,
)

# The same router as agent management (and its management-token check): two routers under /api/v1/agents would
# shadow each other.


def health_view(row: HealthSnapshot) -> dict:
    return {
        "sampled_at": iso(row.sampled_at),
        "cpu_percent": row.cpu_percent,
        "load_average": row.load_average,
        "memory": {
            "total_bytes": row.memory_total_bytes,
            "used_bytes": row.memory_used_bytes,
            "percent": row.memory_percent,
        },
        "disks": row.disks,
        "disk_free_min_bytes": row.disk_free_min_bytes,
        "disk_used_max_percent": row.disk_used_max_percent,
        "uptime_seconds": row.uptime_seconds,
        "processes": row.processes,
        "queue": row.queue,
        "collectors": row.collectors,
        "connectivity": row.connectivity,
    }


def failure_view(row: CollectionFailure) -> dict:
    return {"collector": row.collector, "occurred_at": iso(row.occurred_at), "message": row.message, "count": row.count}


def event_view(row: SecurityEvent, raw: bool = False) -> dict:
    out = {
        "id": row.id,
        "event_reference_id": row.event_reference_id,
        "occurred_at": iso(row.occurred_at),
        "received_at": iso(row.received_at),
        "event_name": row.event_name,
        "severity": row.severity,
        "priority": row.priority,
        "confidence": row.confidence,
        "action": row.action,
        "incident_type": row.incident_type,
        "incident_details": row.incident_details,
        "source": {
            "ip": row.source_ip,
            "port": row.source_port,
            "country": row.source_country,
            "identifier": row.source_identifier,
        },
        "destination": {"ip": row.destination_ip, "port": row.destination_port},
        "request": {"host": row.host, "method": row.http_method, "uri_path": row.uri_path, "uri_query": row.uri_query},
        "asset_name": row.asset_name,
        "practice": {"type": row.practice_type, "subtype": row.practice_subtype, "name": row.practice_name},
        "rule_id": row.rule_id,
        "match": {
            "location": row.matched_location,
            "parameter": row.matched_parameter,
            "sample": row.matched_sample,
            "reason": row.match_reason,
            "indicators": row.found_indicators,
        },
        "source_format": row.source_format,
        "fields": row.fields_raw,
    }
    if raw:
        out["raw"] = row.raw_line
    return out


def log_view(row: OperationalLog) -> dict:
    return {
        "id": row.id,
        "occurred_at": iso(row.occurred_at),
        "level": row.level,
        "component": row.component,
        "category": row.category,
        "message": row.message,
        "source": row.source,
        "attributes": row.attributes,
    }


def nginx_view(row: NginxLog, raw: bool = False) -> dict:
    out = {
        "id": row.id,
        "kind": row.kind,
        "occurred_at": iso(row.occurred_at),
        "vhost": row.vhost,
        "remote_addr": row.remote_addr,
        "method": row.method,
        "path": row.path,
        "status": row.status,
        "bytes_sent": row.bytes_sent,
        "request_time": row.request_time,
        "upstream_status": row.upstream_status,
        "upstream_response_time": row.upstream_response_time,
        "user_agent": row.user_agent,
        "level": row.level,
        "message": row.message,
        "source": row.source,
    }
    if raw:
        out["raw"] = row.raw_line
    return out


@router.get(
    "/{agent_id}/health/",
    summary="The agent's latest health: resources, processes, queue, collectors, failures, alerts",
)
async def health(ctx: HttpContext, agent_id: str):
    agent = await agents.get_agent(agent_id)
    settings = settings_of(ctx)
    latest = await HealthSnapshot.filter(agent_id=agent.id).order_by("-sampled_at").first()
    failures = (
        await CollectionFailure.filter(agent_id=agent.id, occurred_at__gte=now() - timedelta(hours=1))
        .order_by("-occurred_at")
        .limit(20)
    )
    alerts = await Alert.filter(agent_id=agent.id, status="open").order_by("-opened_at")
    return {
        "agent_id": agent.id,
        "status": str(agent.status),
        "connection": agents.connection_state(agent, settings),
        "last_heartbeat_at": iso(agent.last_heartbeat_at),
        "version": agent.version,
        "server": health_view(latest) if latest else None,
        "agent": agent.last_status,
        "recent_failures": [failure_view(f) for f in failures],
        "open_alerts": [
            {"rule": a.rule, "severity": a.severity, "title": a.title, "opened_at": iso(a.opened_at)} for a in alerts
        ],
    }


@router.get("/{agent_id}/heartbeat/", summary="When the agent last checked in, and what it said about itself")
async def heartbeat(ctx: HttpContext, agent_id: str):
    agent = await agents.get_agent(agent_id)
    settings = settings_of(ctx)
    age = (now() - agent.last_heartbeat_at).total_seconds() if agent.last_heartbeat_at else None
    return {
        "agent_id": agent.id,
        "connection": agents.connection_state(agent, settings),
        "last_heartbeat_at": iso(agent.last_heartbeat_at),
        "seconds_since": round(age, 1) if age is not None else None,
        "offline_after_seconds": settings.offline_after_seconds,
        "version": agent.version,
        "hostname": agent.hostname,
        "reported": agent.last_status,
    }


@router.get("/{agent_id}/activity/", summary="What the agent sent in a window: counts of every kind")
async def activity(ctx: HttpContext, agent_id: str, window=Depend(range_params)):
    agent = await agents.get_agent(agent_id)
    start, end = window
    in_window = {"agent_id": agent.id}
    return {
        "agent_id": agent.id,
        "since": iso(start),
        "until": iso(end),
        "last_seen_at": iso(agent.last_seen_at),
        "last_transmission_at": iso(agent.last_transmission_at),
        "batches": await IngestBatch.filter(**in_window, received_at__gte=start, received_at__lte=end).count(),
        "metric_samples": await MetricSample.filter(**in_window, sampled_at__gte=start, sampled_at__lte=end).count(),
        "security_events": await SecurityEvent.filter(
            **in_window, occurred_at__gte=start, occurred_at__lte=end
        ).count(),
        "operational_logs": await OperationalLog.filter(
            **in_window, occurred_at__gte=start, occurred_at__lte=end
        ).count(),
        "nginx_logs": await NginxLog.filter(**in_window, occurred_at__gte=start, occurred_at__lte=end).count(),
        "health_snapshots": await HealthSnapshot.filter(
            **in_window, sampled_at__gte=start, sampled_at__lte=end
        ).count(),
        "collection_failures": await CollectionFailure.filter(
            **in_window, occurred_at__gte=start, occurred_at__lte=end
        ).count(),
    }


@router.get(
    "/{agent_id}/delivery-status/", summary="Is telemetry getting through: recent batches, the agent's queue, drops"
)
async def delivery_status(ctx: HttpContext, agent_id: str):
    agent = await agents.get_agent(agent_id)
    moment = now()
    last = await IngestBatch.filter(agent_id=agent.id).order_by("-received_at").first()
    queue = (agent.last_status or {}).get("queue") or {}
    return {
        "agent_id": agent.id,
        "last_transmission_at": iso(agent.last_transmission_at),
        "last_batch": {"batch_id": last.batch_id, "received_at": iso(last.received_at), "counts": last.counts}
        if last
        else None,
        "batches_last_hour": await IngestBatch.filter(
            agent_id=agent.id, received_at__gte=moment - timedelta(hours=1)
        ).count(),
        "batches_last_day": await IngestBatch.filter(
            agent_id=agent.id, received_at__gte=moment - timedelta(days=1)
        ).count(),
        "queue": queue,
        "dropped": queue.get("dropped"),
        "failures_last_hour": await CollectionFailure.filter(
            agent_id=agent.id, occurred_at__gte=moment - timedelta(hours=1)
        ).count(),
    }


@router.get("/{agent_id}/metrics/", summary="Metrics: each series' latest value, raw samples, or hourly rollups")
async def metrics(
    ctx: HttpContext,
    agent_id: str,
    view=Query("series", type=str, pattern="^(series|samples|hourly)$"),
    name=Query(None, type=str, max_length=255),
    prefix=Query(None, type=str, max_length=255),
    window=Depend(range_params),
    paging=Depend(page_params),
):
    agent = await agents.get_agent(agent_id)
    start, end = window
    if view == "series":
        rows = MetricSeries.filter(agent_id=agent.id).order_by("name", "labels_key")
        if name:
            rows = rows.filter(name=name)
        if prefix:
            rows = rows.filter(name__startswith=prefix)
        return await paged(
            rows,
            paging,
            lambda s: {
                "name": s.name,
                "type": s.metric_type,
                "help": s.help,
                "labels": s.labels,
                "value": s.last_value,
                "sampled_at": iso(s.last_sampled_at),
                "resets": s.resets,
            },
        )
    if view == "hourly":
        rows = MetricRollup.filter(agent_id=agent.id, bucket__gte=start, bucket__lte=end).order_by("bucket", "name")
        if name:
            rows = rows.filter(name=name)
        if prefix:
            rows = rows.filter(name__startswith=prefix)
        return await paged(
            rows,
            paging,
            lambda r: {
                "name": r.name,
                "hour": iso(r.bucket),
                "increase": r.delta_sum,
                "min": r.value_min,
                "max": r.value_max,
                "last": r.value_last,
                "average": (r.value_sum / r.samples) if r.samples else None,
                "samples": r.samples,
            },
        )
    if not name and not prefix:
        raise ApiError(422, "invalid_request", "Raw samples need a metric: pass name= or prefix=.")
    rows = (
        MetricSample.filter(agent_id=agent.id, sampled_at__gte=start, sampled_at__lte=end)
        .select_related("series")
        .order_by("sampled_at")
    )
    rows = rows.filter(name=name) if name else rows.filter(name__startswith=prefix)
    return await paged(
        rows,
        paging,
        lambda s: {
            "name": s.name,
            "labels": s.series.labels,
            "value": s.value,
            "increase": s.delta,
            "reset": s.reset,
            "sampled_at": iso(s.sampled_at),
        },
    )


@router.get(
    "/{agent_id}/events/", summary="Security events, newest first, filtered by action, type, severity, source or path"
)
async def events(
    ctx: HttpContext,
    agent_id: str,
    action=Query(None, type=str, max_length=32),
    incident_type=Query(None, type=str, max_length=128),
    severity=Query(None, type=str, max_length=32),
    source_ip=Query(None, type=str, max_length=64),
    event_reference_id=Query(None, type=str, max_length=128),
    path=Query(None, type=str, max_length=500),
    q=Query(None, type=str, max_length=200),
    include_raw=Query(False, type=bool),
    window=Depend(range_params),
    paging=Depend(page_params),
):
    agent = await agents.get_agent(agent_id)
    start, end = window
    several = [v.strip() for v in (severity or "").split(",") if v.strip()]
    if len(several) > 1:
        severity = None
    rows = SecurityEvent.filter(agent_id=agent.id, occurred_at__gte=start, occurred_at__lte=end).order_by(
        "-occurred_at"
    )
    for column, value in (
        ("action__iexact", action),
        ("incident_type__iexact", incident_type),
        ("severity__iexact", severity),
        ("source_ip", source_ip),
        ("event_reference_id", event_reference_id),
        ("uri_path__icontains", path),
    ):
        if value:
            rows = rows.filter(**{column: value})
    if len(several) > 1:  # severity=Critical,High: any of them, whatever their case
        rows = rows.filter(severity__in=sorted({v for s in several for v in (s, s.lower(), s.title(), s.upper())}))
    if q:  # free text across what a person searches events by
        rows = rows.filter(
            Q(incident_type__icontains=q) | Q(source_ip__icontains=q) | Q(uri_path__icontains=q)
            | Q(host__icontains=q) | Q(matched_sample__icontains=q) | Q(asset_name__icontains=q)
            | Q(event_reference_id__icontains=q) | Q(action__icontains=q)
        )
    return await paged(rows, paging, lambda e: event_view(e, include_raw))


@router.get("/{agent_id}/logs/", summary="Operational logs (open-appsec) or NGINX logs, newest first")
async def logs(
    ctx: HttpContext,
    agent_id: str,
    kind=Query("operational", type=str, pattern="^(operational|nginx_access|nginx_error)$"),
    level=Query(None, type=str, max_length=16),
    category=Query(None, type=str, max_length=32),
    status=Query(None, type=int, ge=100, le=599),
    q=Query(None, type=str, max_length=200),
    include_raw=Query(False, type=bool),
    window=Depend(range_params),
    paging=Depend(page_params),
):
    agent = await agents.get_agent(agent_id)
    start, end = window
    if kind == "operational":
        rows = OperationalLog.filter(agent_id=agent.id, occurred_at__gte=start, occurred_at__lte=end).order_by(
            "-occurred_at"
        )
        if level:
            rows = rows.filter(level=level.lower())
        if category:
            rows = rows.filter(category=category)
        if q:
            rows = rows.filter(message__icontains=q)
        return await paged(rows, paging, log_view)
    rows = NginxLog.filter(
        agent_id=agent.id, kind=kind.removeprefix("nginx_"), occurred_at__gte=start, occurred_at__lte=end
    ).order_by("-occurred_at")
    if status:
        rows = rows.filter(status=status)
    if level:
        rows = rows.filter(level=level.lower())
    if q:
        rows = rows.filter(path__icontains=q) if kind == "nginx_access" else rows.filter(message__icontains=q)
    return await paged(rows, paging, lambda r: nginx_view(r, include_raw))


@router.get("/{agent_id}/health-history/", summary="The server's health over time")
async def health_history(ctx: HttpContext, agent_id: str, window=Depend(range_params), paging=Depend(page_params)):
    agent = await agents.get_agent(agent_id)
    start, end = window
    rows = HealthSnapshot.filter(agent_id=agent.id, sampled_at__gte=start, sampled_at__lte=end).order_by("-sampled_at")
    return await paged(rows, paging, health_view)


@router.get("/{agent_id}/failures/", summary="Collection failures the agent reported")
async def failures(
    ctx: HttpContext,
    agent_id: str,
    collector=Query(None, type=str, max_length=64),
    window=Depend(range_params),
    paging=Depend(page_params),
):
    agent = await agents.get_agent(agent_id)
    start, end = window
    rows = CollectionFailure.filter(agent_id=agent.id, occurred_at__gte=start, occurred_at__lte=end).order_by(
        "-occurred_at"
    )
    if collector:
        rows = rows.filter(collector=collector)
    return await paged(rows, paging, failure_view)
