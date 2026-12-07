"""Taking in an agent's telemetry.

A batch is stored in one transaction, together with a record of its ``batch_id``: the agent only drops its local copy once GodEye
has answered, and an answer means it is all durably stored. The same batch sent again is acknowledged without storing anything;
an item sent again in another batch (after an agent restart) is skipped by its ``item_id``.

Counters: Prometheus counters only ever go up until the process restarts. Each series keeps its last value, so every sample
gets the increase since the one before (``delta``); a value lower than the last means a restart, and the new value is the
increase. Samples are also folded into hourly rollups, which is what analytics read.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sillo.record import transaction
from tortoise.exceptions import IntegrityError

from godeye.core.clock import now
from godeye.core.errors import ApiError
from godeye.ingest.schemas import BatchIn, HeartbeatIn
from godeye.models import (
    Agent,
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
from godeye.telemetry import openappsec

COUNTER_SUFFIXES = ("_total", "_counter")
CUMULATIVE_PARTS = ("_bucket", "_count", "_sum")


def utc(moment: datetime) -> datetime:
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def is_counter(name: str, kind: str) -> bool:
    kind = (kind or "untyped").lower()
    if kind == "counter":
        return True
    if kind in ("histogram", "summary"):
        return name.endswith(CUMULATIVE_PARTS)
    if kind == "untyped":
        return name.endswith(COUNTER_SUFFIXES)
    return False


def labels_key(labels: dict[str, str]) -> str:
    return hashlib.sha1(json.dumps(labels, sort_keys=True).encode()).hexdigest()


def hour_of(moment: datetime) -> datetime:
    return moment.replace(minute=0, second=0, microsecond=0)


async def heartbeat(agent: Agent, beat: HeartbeatIn) -> dict[str, Any]:
    moment = now()
    updates: dict[str, Any] = {
        "last_heartbeat_at": moment,
        "last_seen_at": moment,
        "last_status": {
            "started_at": beat.started_at.isoformat() if beat.started_at else None,
            "uptime_seconds": beat.uptime_seconds,
            "queue": beat.queue,
            "collectors": beat.collectors,
            "processes": beat.processes,
            "received_at": moment.isoformat(),
        },
    }
    if beat.version:
        updates["version"] = beat.version
    if beat.hostname:
        updates["hostname"] = beat.hostname
    await Agent.filter(id=agent.id).update(**updates)
    return {"agent_id": agent.id, "status": str(agent.status), "server_time": moment.isoformat()}


async def _known(model, agent: Agent, item_ids: list[str]) -> set[str]:
    if not item_ids:
        return set()
    found: set[str] = set()
    for start in range(0, len(item_ids), 500):
        chunk = item_ids[start : start + 500]
        found.update(await model.filter(agent_id=agent.id, item_id__in=chunk).values_list("item_id", flat=True))
    return found


async def _metrics(agent: Agent, batch: BatchIn) -> dict[str, int]:
    names = {s.name for scrape in batch.metrics for s in scrape.samples}
    if not names:
        return {"samples": 0, "stored": 0, "resets": 0}
    series: dict[tuple[str, str], MetricSeries] = {
        (row.name, row.labels_key): row for row in await MetricSeries.filter(agent_id=agent.id, name__in=list(names))
    }
    samples: list[MetricSample] = []
    rollups: dict[tuple[str, datetime], dict[str, Any]] = defaultdict(
        lambda: {
            "delta_sum": 0.0,
            "value_min": None,
            "value_max": None,
            "value_last": None,
            "value_sum": 0.0,
            "samples": 0,
            "last_at": None,
        }
    )
    changed: dict[int, MetricSeries] = {}
    resets = 0
    for scrape in sorted(batch.metrics, key=lambda s: s.scraped_at):
        at = utc(scrape.scraped_at)
        for sample in scrape.samples:
            key = (sample.name, labels_key(sample.labels))
            row = series.get(key)
            if row is None:
                row = await MetricSeries.create(
                    agent=agent,
                    name=sample.name,
                    labels=sample.labels,
                    labels_key=key[1],
                    metric_type=(sample.type or "untyped").lower()[:16],
                    help=sample.help,
                )
                series[key] = row
            if row.last_sampled_at is not None and at <= row.last_sampled_at:
                continue  # already have this moment (or a later one): a re-sent scrape
            delta, reset = None, False
            if is_counter(sample.name, sample.type) and row.last_value is not None:
                if sample.value >= row.last_value:
                    delta = sample.value - row.last_value
                else:
                    delta, reset = sample.value, True
                    row.resets += 1
                    resets += 1
            samples.append(
                MetricSample(
                    series_id=row.id,
                    agent_id=agent.id,
                    name=sample.name,
                    value=sample.value,
                    delta=delta,
                    reset=reset,
                    sampled_at=at,
                )
            )
            row.last_value, row.last_sampled_at = sample.value, at
            if sample.help and not row.help:
                row.help = sample.help
            changed[row.id] = row
            bucket = rollups[(sample.name, hour_of(at))]
            bucket["delta_sum"] += delta or 0.0
            bucket["value_min"] = (
                sample.value if bucket["value_min"] is None else min(bucket["value_min"], sample.value)
            )
            bucket["value_max"] = (
                sample.value if bucket["value_max"] is None else max(bucket["value_max"], sample.value)
            )
            bucket["value_sum"] += sample.value
            bucket["samples"] += 1
            if bucket["last_at"] is None or at >= bucket["last_at"]:
                bucket["value_last"], bucket["last_at"] = sample.value, at
    if samples:
        await MetricSample.bulk_create(samples, batch_size=1000)
    for row in changed.values():
        await row.save(update_fields=["last_value", "last_sampled_at", "resets", "help", "updated_at"])
    for (name, hour), part in rollups.items():
        existing = await MetricRollup.get_or_none(agent_id=agent.id, name=name, bucket=hour)
        if existing is None:
            await MetricRollup.create(
                agent=agent,
                name=name,
                bucket=hour,
                delta_sum=part["delta_sum"],
                value_min=part["value_min"],
                value_max=part["value_max"],
                value_last=part["value_last"],
                value_sum=part["value_sum"],
                samples=part["samples"],
            )
        else:
            existing.delta_sum += part["delta_sum"]
            existing.value_min = (
                part["value_min"] if existing.value_min is None else min(existing.value_min, part["value_min"])
            )
            existing.value_max = (
                part["value_max"] if existing.value_max is None else max(existing.value_max, part["value_max"])
            )
            existing.value_last = part["value_last"]
            existing.value_sum += part["value_sum"]
            existing.samples += part["samples"]
            await existing.save()
    return {"samples": sum(len(s.samples) for s in batch.metrics), "stored": len(samples), "resets": resets}


async def _events(agent: Agent, batch: BatchIn, moment: datetime) -> int:
    known = await _known(SecurityEvent, agent, [e.item_id for e in batch.events])
    rows = []
    for event in batch.events:
        if event.item_id in known:
            continue
        known.add(event.item_id)
        fields = dict(event.fields)
        parsed_time = None
        if not fields:
            _, fields, parsed_time = openappsec.parse_line(event.raw)
        rows.append(
            SecurityEvent(
                agent_id=agent.id,
                item_id=event.item_id,
                received_at=moment,
                source_format=event.format,
                occurred_at=utc(event.occurred_at or openappsec.time_of(fields) or parsed_time or moment),
                fields_raw=fields,
                raw_line=event.raw,
                **openappsec.normalise(fields),
            )
        )
    if rows:
        await SecurityEvent.bulk_create(rows, batch_size=500)
    return len(rows)


async def _simple(model, agent: Agent, items, build) -> int:
    known = await _known(model, agent, [i.item_id for i in items])
    rows = []
    for item in items:
        if item.item_id in known:
            continue
        known.add(item.item_id)
        rows.append(build(item))
    if rows:
        await model.bulk_create(rows, batch_size=500)
    return len(rows)


async def ingest(agent: Agent, batch: BatchIn, settings) -> dict[str, Any]:
    """Store *batch* for *agent* and say what was stored. A batch already taken in is acknowledged as a duplicate."""
    if batch.size() > settings.max_batch_items:
        raise ApiError(413, "batch_too_large", f"A batch holds at most {settings.max_batch_items} items; split it.")
    if await IngestBatch.filter(agent_id=agent.id, batch_id=batch.batch_id).exists():
        return {"batch_id": batch.batch_id, "accepted": True, "duplicate": True}
    moment = now()

    def log_row(item):
        return OperationalLog(
            agent_id=agent.id,
            item_id=item.item_id,
            occurred_at=utc(item.occurred_at),
            received_at=moment,
            level=item.level.lower()[:16],
            component=item.component,
            category=item.category[:32],
            message=item.message,
            source=item.source,
            attributes=item.attributes,
        )

    def nginx_row(item):
        return NginxLog(
            agent_id=agent.id,
            received_at=moment,
            raw_line=item.raw,
            **{**item.model_dump(exclude={"raw"}), "occurred_at": utc(item.occurred_at)},
        )

    def health_row(item):
        disks = item.disks
        free = [d.get("free_bytes") for d in disks if isinstance(d.get("free_bytes"), (int, float))]
        used = [d.get("used_percent") for d in disks if isinstance(d.get("used_percent"), (int, float))]
        return HealthSnapshot(
            agent_id=agent.id,
            **{**item.model_dump(), "sampled_at": utc(item.sampled_at)},
            disk_free_min_bytes=min(free) if free else None,
            disk_used_max_percent=max(used) if used else None,
        )

    def failure_row(item):
        return CollectionFailure(agent_id=agent.id, **{**item.model_dump(), "occurred_at": utc(item.occurred_at)})

    try:
        async with transaction():
            counts = {
                "metrics": await _metrics(agent, batch),
                "events": {"received": len(batch.events), "stored": await _events(agent, batch, moment)},
                "logs": {
                    "received": len(batch.logs),
                    "stored": await _simple(OperationalLog, agent, batch.logs, log_row),
                },
                "nginx": {
                    "received": len(batch.nginx),
                    "stored": await _simple(NginxLog, agent, batch.nginx, nginx_row),
                },
                "health": {
                    "received": len(batch.health),
                    "stored": await _simple(HealthSnapshot, agent, batch.health, health_row),
                },
                "failures": {
                    "received": len(batch.failures),
                    "stored": await _simple(CollectionFailure, agent, batch.failures, failure_row),
                },
            }
            await IngestBatch.create(
                agent=agent,
                batch_id=batch.batch_id,
                received_at=moment,
                counts=counts,
                agent_version=batch.agent_version,
            )
            updates: dict[str, Any] = {"last_transmission_at": moment, "last_seen_at": moment}
            if batch.agent_version:
                updates["version"] = batch.agent_version
            if batch.hostname:
                updates["hostname"] = batch.hostname
            await Agent.filter(id=agent.id).update(**updates)
    except IntegrityError:
        # The same batch arrived twice at once and the other copy won: it is stored, so this one is acknowledged too.
        if await IngestBatch.filter(agent_id=agent.id, batch_id=batch.batch_id).exists():
            return {"batch_id": batch.batch_id, "accepted": True, "duplicate": True}
        raise
    return {"batch_id": batch.batch_id, "accepted": True, "duplicate": False, "counts": counts}
