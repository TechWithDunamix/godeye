"""Analytics across agents (all of them, one, or those with one external reference).

Traffic numbers come from the hourly metric rollups, so a week across a thousand agents reads a few thousand rows, not millions
of samples. Event numbers are counted in the database, grouped by the hour with the dialect's own function. Results are cached
briefly (the window is rounded to the minute so repeated calls share a key).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from tortoise import connections
from tortoise.functions import Count, Sum

from godeye.core.clock import iso, now
from godeye.models import Agent, AgentStatus, Alert, MetricRollup, NginxLog, SecurityEvent

#: open-appsec's Prometheus metrics (https://docs.openappsec.io/prometheus), grouped by what they measure
TOTAL = "total_requests_counter"
BLOCKED = (
    "requests_blocked_by_waf_counter",
    "requests_blocked_by_open_api_counter",
    "requests_blocked_by_bot_protection_counter",
    "requests_blocked_by_force_and_exception_counter",
)
STATUS = {
    "2xx": "2xx_status_code_responses_counter",
    "4xx": "4xx_status_code_responses_counter",
    "5xx": "5xx_status_code_responses_counter",
}
THREAT_LEVELS = {
    "none_or_info": "requests_threat_level_info_and_no_threat_counter",
    "low": "requests_threat_level_low_counter",
    "medium": "requests_threat_level_medium_counter",
    "high": "requests_threat_level_high_counter",
}
ATTACK_TYPES = {
    "sql_injection": "sql_injection_attacks_type_counter",
    "vulnerability_scanning": "vulnerability_scanning_attacks_type_counter",
    "path_traversal": "path_traversal_attacks_type_counter",
    "ldap_injection": "ldap_injection_attacks_type_counter",
    "evasion_techniques": "evasion_techniques_attacks_type_counter",
    "remote_code_execution": "remote_code_execution_attacks_type_counter",
    "xml_external_entity": "xml_extern_entity_attacks_type_counter",
    "cross_site_scripting": "cross_site_scripting_attacks_type_counter",
    "general": "general_attacks_type_counter",
}
#: securityAction values that mean the request was stopped
BLOCKING_ACTIONS = ("prevent", "block", "drop", "reject")


async def scope(agent_id: str | None, external_reference: str | None) -> list[str] | None:
    """The agents a query covers; ``None`` means every agent."""
    if agent_id:
        return [agent_id]
    if external_reference:
        return list(await Agent.filter(external_reference=external_reference).values_list("id", flat=True))
    return None


def _in(queryset, agents: list[str] | None, column: str = "agent_id"):
    return queryset if agents is None else queryset.filter(**{f"{column}__in": agents})


async def metric_sums(names: list[str], start: datetime, end: datetime, agents: list[str] | None) -> dict[str, float]:
    rows = (
        await _in(MetricRollup.filter(name__in=names, bucket__gte=start, bucket__lte=end), agents)
        .annotate(total=Sum("delta_sum"))
        .group_by("name")
        .values("name", "total")
    )
    found = {r["name"]: float(r["total"] or 0) for r in rows}
    return {n: found.get(n, 0.0) for n in names}


async def metric_hours(
    names: list[str], start: datetime, end: datetime, agents: list[str] | None
) -> dict[str, dict[str, float]]:
    rows = (
        await _in(MetricRollup.filter(name__in=names, bucket__gte=start, bucket__lte=end), agents)
        .annotate(total=Sum("delta_sum"))
        .group_by("bucket", "name")
        .values("bucket", "name", "total")
    )
    out: dict[str, dict[str, float]] = defaultdict(dict)
    for r in rows:
        out[iso(r["bucket"])][r["name"]] = float(r["total"] or 0)
    return out


async def event_hours(
    start: datetime, end: datetime, agents: list[str] | None, blocking_only: bool = False
) -> dict[str, int]:
    """Security events per hour, counted by the database."""
    conn = connections.get("default")
    dialect = conn.capabilities.dialect
    if dialect == "postgres":
        hour, mark = "date_trunc('hour', occurred_at)", lambda i: f"${i}"
    else:
        hour, mark = "strftime('%Y-%m-%dT%H:00:00', occurred_at)", lambda i: "?"
    params: list[Any] = [start, end]
    where = [f"occurred_at >= {mark(1)}", f"occurred_at <= {mark(2)}"]
    if agents is not None:
        if not agents:
            return {}
        marks = ", ".join(mark(len(params) + i + 1) for i in range(len(agents)))
        params.extend(agents)
        where.append(f"agent_id IN ({marks})")
    if blocking_only:
        marks = ", ".join(mark(len(params) + i + 1) for i in range(len(BLOCKING_ACTIONS)))
        params.extend(BLOCKING_ACTIONS)
        where.append(f"LOWER(action) IN ({marks})")
    if dialect != "postgres":
        params[0], params[1] = start.isoformat(sep=" "), end.isoformat(sep=" ")
    sql = f"SELECT {hour} AS hour, COUNT(*) AS n FROM security_events WHERE {' AND '.join(where)} GROUP BY 1 ORDER BY 1"
    rows = await conn.execute_query_dict(sql, params)
    out = {}
    for r in rows:
        key = r["hour"]
        key = iso(key) if isinstance(key, datetime) else f"{key}Z"
        out[key] = int(r["n"])
    return out


def hours_between(start: datetime, end: datetime) -> list[str]:
    first = start.replace(minute=0, second=0, microsecond=0)
    out, at = [], first
    while at <= end:
        out.append(iso(at))
        at += timedelta(hours=1)
    return out


async def overview(start: datetime, end: datetime, agents: list[str] | None, offline_after: int) -> dict[str, Any]:
    agent_rows = _in(Agent.all(), agents, "id")
    by_status = {s.value: 0 for s in AgentStatus}
    for row in await agent_rows.annotate(n=Count("id")).group_by("status").values("status", "n"):
        by_status[str(row["status"])] = int(row["n"])
    cutoff = now() - timedelta(seconds=offline_after)
    online = await agent_rows.filter(last_heartbeat_at__gte=cutoff).count()
    events = _in(SecurityEvent.filter(occurred_at__gte=start, occurred_at__lte=end), agents)
    by_action = {
        str(r["action"] or "unknown"): int(r["n"])
        for r in await events.annotate(n=Count("id")).group_by("action").values("action", "n")
    }
    sums = await metric_sums([TOTAL, *BLOCKED], start, end, agents)
    return {
        "since": iso(start),
        "until": iso(end),
        "agents": {
            "total": sum(by_status.values()),
            "by_status": by_status,
            "online": online,
            "offline": max(0, by_status["active"] + by_status["pending"] - online),
        },
        "requests": {
            "total": sums[TOTAL],
            "blocked": sum(sums[n] for n in BLOCKED),
            "blocked_by": {n.removeprefix("requests_blocked_by_").removesuffix("_counter"): sums[n] for n in BLOCKED},
        },
        "security_events": {"total": sum(by_action.values()), "by_action": by_action},
        "open_alerts": await _in(Alert.filter(status="open"), agents).count(),
    }


async def traffic(start: datetime, end: datetime, agents: list[str] | None) -> dict[str, Any]:
    names = [TOTAL, *BLOCKED, *STATUS.values()]
    hours = await metric_hours(names, start, end, agents)
    series = []
    for hour in hours_between(start, end):
        row = hours.get(hour, {})
        series.append(
            {
                "hour": hour,
                "requests": row.get(TOTAL, 0.0),
                "blocked": sum(row.get(n, 0.0) for n in BLOCKED),
                **{label: row.get(name, 0.0) for label, name in STATUS.items()},
            }
        )
    totals = await metric_sums(names, start, end, agents)
    return {
        "since": iso(start),
        "until": iso(end),
        "totals": {
            "requests": totals[TOTAL],
            "blocked": sum(totals[n] for n in BLOCKED),
            **{label: totals[name] for label, name in STATUS.items()},
        },
        "hourly": series,
    }


async def attacks(start: datetime, end: datetime, agents: list[str] | None) -> dict[str, Any]:
    counted = await event_hours(start, end, agents)
    by_metric = await metric_sums(list(ATTACK_TYPES.values()), start, end, agents)
    return {
        "since": iso(start),
        "until": iso(end),
        "events_hourly": [{"hour": h, "events": counted.get(h, 0)} for h in hours_between(start, end)],
        "events_total": sum(counted.values()),
        "by_type_from_metrics": {label: by_metric[name] for label, name in ATTACK_TYPES.items()},
    }


async def attack_categories(start: datetime, end: datetime, agents: list[str] | None) -> dict[str, Any]:
    events = _in(SecurityEvent.filter(occurred_at__gte=start, occurred_at__lte=end), agents)
    rows = await events.annotate(n=Count("id")).group_by("incident_type").order_by("-n").values("incident_type", "n")
    return {
        "since": iso(start),
        "until": iso(end),
        "categories": [{"incident_type": r["incident_type"] or "unknown", "events": int(r["n"])} for r in rows],
    }


async def top_source_ips(start: datetime, end: datetime, agents: list[str] | None, limit: int) -> dict[str, Any]:
    events = _in(SecurityEvent.filter(occurred_at__gte=start, occurred_at__lte=end, source_ip__not_isnull=True), agents)
    rows = (
        await events.annotate(n=Count("id")).group_by("source_ip").order_by("-n").limit(limit).values("source_ip", "n")
    )
    return {
        "since": iso(start),
        "until": iso(end),
        "sources": [{"source_ip": r["source_ip"], "events": int(r["n"])} for r in rows],
    }


async def blocked_requests(start: datetime, end: datetime, agents: list[str] | None) -> dict[str, Any]:
    counted = await event_hours(start, end, agents, blocking_only=True)
    hours = await metric_hours(list(BLOCKED), start, end, agents)
    series = [
        {
            "hour": h,
            "blocked_events": counted.get(h, 0),
            "blocked_requests": sum(hours.get(h, {}).get(n, 0.0) for n in BLOCKED),
        }
        for h in hours_between(start, end)
    ]
    totals = await metric_sums(list(BLOCKED), start, end, agents)
    return {
        "since": iso(start),
        "until": iso(end),
        "hourly": series,
        "totals": {
            "blocked_requests": sum(totals.values()),
            "blocked_events": sum(counted.values()),
            "by_protection": {
                n.removeprefix("requests_blocked_by_").removesuffix("_counter"): v for n, v in totals.items()
            },
        },
    }


async def threat_levels(start: datetime, end: datetime, agents: list[str] | None) -> dict[str, Any]:
    sums = await metric_sums(list(THREAT_LEVELS.values()), start, end, agents)
    events = _in(SecurityEvent.filter(occurred_at__gte=start, occurred_at__lte=end), agents)
    by_severity = {
        str(r["severity"] or "unknown"): int(r["n"])
        for r in await events.annotate(n=Count("id")).group_by("severity").values("severity", "n")
    }
    return {
        "since": iso(start),
        "until": iso(end),
        "requests_by_threat_level": {label: sums[name] for label, name in THREAT_LEVELS.items()},
        "events_by_severity": by_severity,
    }


#: open-appsec's "Any" asset means no asset was configured: the request's host names it instead
GENERIC_ASSETS = {"", "any", "none"}
#: securityAction values for a request open-appsec let through because an exception or override said so
OVERRIDE_ACTIONS = ("accept", "allow", "override")
HIGH_AND_ABOVE = ("critical", "high")
SUBTYPES = {"web application": "app", "api": "api", "anti bot": "bot", "bot": "bot"}


def asset_of(asset_name: str | None, host: str | None) -> str:
    name = (asset_name or "").strip()
    return name if name.lower() not in GENERIC_ASSETS else (host or "unknown")


async def dashboard(start: datetime, end: datetime, agents: list[str] | None, limit: int = 10) -> dict[str, Any]:
    """Everything an AppSec dashboard shows for a window, counted in the database.

    Requests and sources come from the NGINX access log the agent sends (open-appsec 1.1.36 doesn't publish request
    counters); when there are no NGINX lines, the request total falls back to open-appsec's counter if it exists.
    """
    events = _in(SecurityEvent.filter(occurred_at__gte=start, occurred_at__lte=end), agents)
    access = _in(NginxLog.filter(kind="access", occurred_at__gte=start, occurred_at__lte=end), agents)

    requests = await access.count()
    sources = len(await access.filter(remote_addr__not_isnull=True).distinct().values_list("remote_addr", flat=True))
    if not requests:
        requests = int((await metric_sums([TOTAL], start, end, agents))[TOTAL])

    # One grouped read gives every per-asset, per-severity, per-action number.
    groups = (
        await events.annotate(n=Count("id"))
        .group_by("asset_name", "host", "severity", "action", "practice_subtype")
        .values("asset_name", "host", "severity", "action", "practice_subtype", "n")
    )
    by_action: dict[str, int] = defaultdict(int)
    by_severity: dict[str, int] = defaultdict(int)
    assets: dict[str, dict[str, Any]] = {}
    for g in groups:
        n = int(g["n"])
        action = (g["action"] or "unknown").lower()
        severity = (g["severity"] or "unknown").lower()
        by_action[action] += n
        by_severity[severity] += n
        name = asset_of(g["asset_name"], g["host"])
        row = assets.setdefault(
            name,
            {"asset": name, "events": 0, "requests": None, "app_prevents": 0, "api_prevents": 0, "bot_prevents": 0,
             "critical": 0, "high": 0, "policy_overrides": 0},
        )
        row["events"] += n
        if action in BLOCKING_ACTIONS:
            row[f"{SUBTYPES.get((g['practice_subtype'] or '').lower(), 'app')}_prevents"] += n
        if severity in ("critical", "high"):
            row[severity] += n
        if action in OVERRIDE_ACTIONS:
            row["policy_overrides"] += n

    # Requests per asset: NGINX lines carry the virtual host when the log format has it.
    per_vhost = {
        r["vhost"]: int(r["n"])
        for r in await access.filter(vhost__not_isnull=True).annotate(n=Count("id")).group_by("vhost").values("vhost", "n")
    }
    for name, row in assets.items():
        if name in per_vhost:
            row["requests"] = per_vhost[name]
    if len(assets) == 1 and not per_vhost:
        next(iter(assets.values()))["requests"] = requests

    top_sources = (
        await events.filter(source_ip__not_isnull=True, severity__in=["Critical", "High", "critical", "high"])
        .annotate(n=Count("id"))
        .group_by("source_ip")
        .order_by("-n")
        .limit(limit)
        .values("source_ip", "n")
    )
    suspected = len(await events.filter(source_ip__not_isnull=True).distinct().values_list("source_ip", flat=True))
    all_hours = await event_hours(start, end, agents)
    blocked_hours = await event_hours(start, end, agents, blocking_only=True)
    ranked_assets = sorted(assets.values(), key=lambda r: -r["events"])
    return {
        "since": iso(start),
        "until": iso(end),
        "traffic": {"requests": requests, "sources": sources},
        "malicious": {"assets_targeted": len(assets), "suspected_sources": suspected},
        "actions": {
            "prevents": sum(v for k, v in by_action.items() if k in BLOCKING_ACTIONS),
            "detects": by_action.get("detect", 0),
            "overrides": sum(v for k, v in by_action.items() if k in OVERRIDE_ACTIONS),
            "by_action": dict(by_action),
        },
        "top_sources_high_and_above": [{"source_ip": r["source_ip"], "events": int(r["n"])} for r in top_sources],
        "timeline": [
            {"hour": h, "events": all_hours.get(h, 0), "prevented": blocked_hours.get(h, 0)} for h in hours_between(start, end)
        ],
        "levels": dict(by_severity),
        "top_assets": [{"asset": r["asset"], "events": r["events"]} for r in ranked_assets[:limit]],
        "assets": ranked_assets,
    }
