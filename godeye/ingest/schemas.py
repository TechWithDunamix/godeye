"""What an agent sends. Every item carries an ``item_id`` the agent chose when it queued it, stable across retries."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ItemId = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")


class Sample(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    #: As the exposition declared it (counter, gauge, histogram, summary, untyped)
    type: str = Field(default="untyped", max_length=16)
    help: str = Field(default="", max_length=2000)
    labels: dict[str, str] = Field(default_factory=dict)
    value: float


class Scrape(BaseModel):
    """One scrape of the local Prometheus endpoint: every sample it returned, at one time."""

    item_id: str = ItemId
    scraped_at: datetime
    samples: list[Sample] = Field(default_factory=list, max_length=20000)


class EventIn(BaseModel):
    item_id: str = ItemId
    #: syslog, cef or json: the format open-appsec wrote it in
    format: Literal["syslog", "cef", "json"]
    raw: str = Field(min_length=1, max_length=200_000)
    #: The fields the agent parsed (GodEye parses the raw line itself when this is empty)
    fields: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime | None = None
    #: Where the agent read it: syslog, or a file path
    source: str | None = Field(default=None, max_length=255)


class LogIn(BaseModel):
    item_id: str = ItemId
    occurred_at: datetime
    level: str = Field(default="info", max_length=16)
    component: str | None = Field(default=None, max_length=128)
    category: str = Field(default="other", max_length=32)
    message: str = Field(max_length=50_000)
    source: str | None = Field(default=None, max_length=255)
    attributes: dict[str, Any] = Field(default_factory=dict)


class NginxIn(BaseModel):
    item_id: str = ItemId
    kind: Literal["access", "error"]
    occurred_at: datetime
    raw: str = Field(max_length=50_000)
    vhost: str | None = Field(default=None, max_length=255)
    remote_addr: str | None = Field(default=None, max_length=64)
    method: str | None = Field(default=None, max_length=16)
    path: str | None = Field(default=None, max_length=8000)
    status: int | None = None
    bytes_sent: int | None = None
    request_time: float | None = None
    upstream_status: str | None = Field(default=None, max_length=64)
    upstream_response_time: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=2000)
    level: str | None = Field(default=None, max_length=16)
    message: str | None = Field(default=None, max_length=50_000)
    source: str | None = Field(default=None, max_length=255)


class HealthIn(BaseModel):
    item_id: str = ItemId
    sampled_at: datetime
    cpu_percent: float | None = None
    load_average: list[float] = Field(default_factory=list, max_length=3)
    memory_total_bytes: int | None = None
    memory_used_bytes: int | None = None
    memory_percent: float | None = None
    disks: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    uptime_seconds: float | None = None
    processes: dict[str, Any] = Field(default_factory=dict)
    queue: dict[str, Any] = Field(default_factory=dict)
    collectors: dict[str, Any] = Field(default_factory=dict)
    connectivity: dict[str, Any] = Field(default_factory=dict)


class FailureIn(BaseModel):
    item_id: str = ItemId
    collector: str = Field(max_length=64)
    occurred_at: datetime
    message: str = Field(max_length=5000)
    count: int = Field(default=1, ge=1)


class BatchIn(BaseModel):
    """One delivery. Sending the same ``batch_id`` again is safe: it is acknowledged and nothing is stored twice."""

    batch_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    sent_at: datetime | None = None
    agent_version: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    metrics: list[Scrape] = Field(default_factory=list)
    events: list[EventIn] = Field(default_factory=list)
    logs: list[LogIn] = Field(default_factory=list)
    nginx: list[NginxIn] = Field(default_factory=list)
    health: list[HealthIn] = Field(default_factory=list)
    failures: list[FailureIn] = Field(default_factory=list)

    def size(self) -> int:
        return (
            sum(len(s.samples) for s in self.metrics)
            + len(self.events)
            + len(self.logs)
            + len(self.nginx)
            + len(self.health)
            + len(self.failures)
        )


class HeartbeatIn(BaseModel):
    version: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    started_at: datetime | None = None
    uptime_seconds: float | None = None
    #: The local queue: pending items by kind, bytes on disk, oldest item's age, items dropped for space
    queue: dict[str, Any] = Field(default_factory=dict)
    #: Each collector: enabled, last success, last error
    collectors: dict[str, Any] = Field(default_factory=dict)
    #: open-appsec, nginx and the agent itself: running or not
    processes: dict[str, Any] = Field(default_factory=dict)
