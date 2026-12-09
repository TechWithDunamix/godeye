"""Every model GodEye stores. Tortoise reads ``__models__``."""

from godeye.models.agents import Agent, AgentAccessToken, AgentCredential, AgentStatus
from godeye.models.alerts import Alert
from godeye.models.audit import AuditEntry
from godeye.models.telemetry import (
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

__models__ = [
    Agent,
    AgentAccessToken,
    AgentCredential,
    Alert,
    AuditEntry,
    CollectionFailure,
    HealthSnapshot,
    IngestBatch,
    MetricRollup,
    MetricSample,
    MetricSeries,
    NginxLog,
    OperationalLog,
    SecurityEvent,
]

__all__ = [m.__name__ for m in __models__] + ["AgentStatus"]
