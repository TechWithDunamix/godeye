"""Recording who changed what about an agent. Never a key or a token: only which management token acted, by position."""

from __future__ import annotations

from typing import Any

from sillo import HttpContext

from godeye.core.clock import iso, now
from godeye.models import AuditEntry

#: Never written to an audit entry, whatever a caller passes
SECRET_KEYS = {"api_key", "key", "token", "key_hash"}


def actor_of(ctx: HttpContext | None) -> tuple[str, str | None]:
    if ctx is None:
        return "agent", None
    actor = getattr(ctx.state, "godeye_actor", None) or "management API"
    client = ctx.client.host if ctx.client else None
    return actor, client


async def record(agent_id: str, topic: str, action: str, ctx: HttpContext | None = None, **details: Any) -> None:
    actor, client = actor_of(ctx)
    clean = {k: v for k, v in details.items() if k not in SECRET_KEYS and v is not None}
    await AuditEntry.create(
        agent_id=agent_id, at=now(), actor=actor, client_ip=client, topic=topic, action=action, details=clean
    )


def view(entry: AuditEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "agent_id": entry.agent_id,
        "at": iso(entry.at),
        "actor": entry.actor,
        "client_ip": entry.client_ip,
        "topic": entry.topic,
        "action": entry.action,
        "details": entry.details,
    }
