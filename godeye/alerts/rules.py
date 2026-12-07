"""Alert rules, evaluated every minute for every active agent.

Each rule looks at what GodEye already stores and says whether a condition holds now. A holding condition opens one alert per
agent and rule (or refreshes the open one); a condition that stops holding resolves it. Nothing is sent anywhere: Nobus reads
alerts through the API and decides who to tell.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from godeye.core.clock import iso, now
from godeye.models import Agent, AgentStatus, Alert, CollectionFailure, HealthSnapshot, SecurityEvent

DISK_CRITICAL_PERCENT = 90.0
QUEUE_BACKLOG_ITEMS = 10_000
FAILURES_IN_15_MIN = 5
SPIKE_MIN_EVENTS = 50
SPIKE_FACTOR = 5.0


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    details: dict[str, Any]


async def evaluate_agent(agent: Agent, offline_after: int, moment: datetime) -> list[Finding]:
    found: list[Finding] = []
    if agent.status == AgentStatus.ACTIVE and agent.last_heartbeat_at is not None:
        silent = (moment - agent.last_heartbeat_at).total_seconds()
        if silent > offline_after:
            found.append(
                Finding(
                    "agent_offline",
                    "critical" if silent > 3600 else "warning",
                    f"{agent.name} has not checked in for {int(silent // 60)} minutes",
                    {"last_heartbeat_at": iso(agent.last_heartbeat_at), "seconds_silent": int(silent)},
                )
            )
    reported = agent.last_status or {}
    processes = reported.get("processes") or {}
    for process, label in (("openappsec", "open-appsec"), ("nginx", "NGINX")):
        state = processes.get(process)
        if isinstance(state, dict) and state.get("expected", True) and state.get("running") is False:
            found.append(
                Finding(f"{process}_down", "critical", f"{label} isn't running on {agent.name}", {"process": state})
            )
    queue = reported.get("queue") or {}
    pending = queue.get("pending")
    if isinstance(pending, (int, float)) and pending >= QUEUE_BACKLOG_ITEMS:
        found.append(
            Finding(
                "queue_backlog",
                "warning",
                f"{agent.name} has {int(pending)} items waiting to be sent",
                {"queue": queue},
            )
        )
    dropped = queue.get("dropped")
    if isinstance(dropped, dict) and any(isinstance(v, (int, float)) and v > 0 for v in dropped.values()):
        found.append(
            Finding(
                "telemetry_dropped",
                "warning",
                f"{agent.name} dropped telemetry to stay within its disk limit",
                {"dropped": dropped},
            )
        )
    latest = await HealthSnapshot.filter(agent_id=agent.id).order_by("-sampled_at").first()
    if latest and latest.disk_used_max_percent is not None and latest.disk_used_max_percent >= DISK_CRITICAL_PERCENT:
        found.append(
            Finding(
                "disk_low",
                "critical",
                f"A disk on {agent.name} is {latest.disk_used_max_percent:.0f}% full",
                {"disks": latest.disks, "sampled_at": iso(latest.sampled_at)},
            )
        )
    failures = await CollectionFailure.filter(agent_id=agent.id, occurred_at__gte=moment - timedelta(minutes=15))
    total = sum(f.count for f in failures)
    if total >= FAILURES_IN_15_MIN:
        collectors = sorted({f.collector for f in failures})
        found.append(
            Finding(
                "collection_failing",
                "warning",
                f"{agent.name} can't collect from {', '.join(collectors)}",
                {"failures_15_min": total, "collectors": collectors},
            )
        )
    recent = await SecurityEvent.filter(agent_id=agent.id, occurred_at__gte=moment - timedelta(minutes=15)).count()
    if recent >= SPIKE_MIN_EVENTS:
        day = await SecurityEvent.filter(
            agent_id=agent.id,
            occurred_at__gte=moment - timedelta(hours=24),
            occurred_at__lt=moment - timedelta(minutes=15),
        ).count()
        usual = day / 95  # quarter-hours in the rest of the day
        if recent >= max(SPIKE_MIN_EVENTS, usual * SPIKE_FACTOR):
            found.append(
                Finding(
                    "attack_spike",
                    "warning",
                    f"{recent} security events on {agent.name} in 15 minutes",
                    {"events_15_min": recent, "usual_15_min": round(usual, 1)},
                )
            )
    return found


async def evaluate(offline_after: int) -> dict[str, int]:
    """Run every rule for every agent; open, refresh and resolve alerts. Returns how many opened and resolved."""
    moment = now()
    opened = resolved = 0
    async for agent in Agent.filter(status__in=[AgentStatus.ACTIVE, AgentStatus.PENDING]):
        findings = {f.rule: f for f in await evaluate_agent(agent, offline_after, moment)}
        open_alerts = {a.rule: a for a in await Alert.filter(agent_id=agent.id, status="open")}
        for rule, finding in findings.items():
            alert = open_alerts.get(rule)
            if alert is None:
                await Alert.create(
                    agent=agent,
                    rule=rule,
                    severity=finding.severity,
                    title=finding.title,
                    details=finding.details,
                    opened_at=moment,
                    last_seen_at=moment,
                )
                opened += 1
            else:
                alert.severity, alert.title, alert.details, alert.last_seen_at = (
                    finding.severity,
                    finding.title,
                    finding.details,
                    moment,
                )
                await alert.save()
        for rule, alert in open_alerts.items():
            if rule not in findings:
                alert.status, alert.resolved_at = "resolved", moment
                await alert.save(update_fields=["status", "resolved_at", "updated_at"])
                resolved += 1
    # Alerts of agents that were disabled, revoked or deleted meanwhile are resolved too.
    resolved += await Alert.filter(status="open", agent__status__in=[AgentStatus.DISABLED, AgentStatus.REVOKED]).update(
        status="resolved", resolved_at=moment
    )
    return {"opened": opened, "resolved": resolved}
