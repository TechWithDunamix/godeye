"""Agent lifecycle: what Nobus can do to an agent, and how an agent is shown."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sillo.record import transaction

from godeye.core import security
from godeye.core.clock import iso, now
from godeye.core.errors import ApiError
from godeye.login.service import login_view
from godeye.models import Agent, AgentCredential, AgentStatus, Alert


async def get_agent(agent_id: str) -> Agent:
    agent = await Agent.get_or_none(id=agent_id)
    if agent is None:
        raise ApiError(404, "agent_not_found", f"No agent {agent_id}.")
    return agent


async def issue_key(agent: Agent, settings) -> str:
    """A new credential for *agent*; the raw key is returned here and nowhere else."""
    key, key_id = security.new_key(settings.key_environment)
    await AgentCredential.create(agent=agent, key_id=key_id, key_hash=security.hash_key(key, settings.key_pepper))
    return key


async def create(settings, *, name: str, external_reference: str | None, metadata: dict[str, Any]) -> tuple[Agent, str]:
    async with transaction():
        agent = await Agent.create(
            id=security.new_id("agt"),
            name=name,
            external_reference=external_reference,
            metadata=metadata or {},
        )
        key = await issue_key(agent, settings)
    return agent, key


async def update(agent: Agent, changes: dict[str, Any]) -> Agent:
    for field in ("name", "external_reference", "metadata"):
        if field in changes:
            setattr(agent, field, changes[field])
    await agent.save()
    return agent


async def set_status(agent: Agent, status: AgentStatus) -> Agent:
    if agent.status == AgentStatus.REVOKED and status != AgentStatus.REVOKED:
        raise ApiError(
            409, "agent_revoked", "A revoked agent can't be enabled or disabled; rotate its key to bring it back."
        )
    if status == AgentStatus.ACTIVE and agent.activated_at is None:
        status = AgentStatus.PENDING  # enabled again, but it has never been heard from
    agent.status = status
    await agent.save(update_fields=["status", "updated_at"])
    return agent


async def revoke(agent: Agent) -> Agent:
    moment = now()
    async with transaction():
        await AgentCredential.filter(agent_id=agent.id, revoked_at=None).update(revoked_at=moment)
        agent.status, agent.revoked_at = AgentStatus.REVOKED, moment
        await agent.save(update_fields=["status", "revoked_at", "updated_at"])
    return agent


async def rotate(agent: Agent, settings, grace_seconds: int | None = None) -> tuple[Agent, str, Any]:
    """A new key for *agent*. Its other keys stop now, or after *grace_seconds* so the new one can be delivered first."""
    grace = settings.rotation_grace_seconds if grace_seconds is None else grace_seconds
    moment = now()
    async with transaction():
        current = AgentCredential.filter(agent_id=agent.id, revoked_at=None)
        if grace > 0:
            until = moment + timedelta(seconds=grace)
            await current.filter(expires_at=None).update(expires_at=until)
            await current.filter(expires_at__gt=until).update(expires_at=until)
        else:
            until = moment
            await current.update(revoked_at=moment)
        key = await issue_key(agent, settings)
        if agent.status == AgentStatus.REVOKED:
            agent.status = AgentStatus.ACTIVE if agent.activated_at else AgentStatus.PENDING
            agent.revoked_at = None
            await agent.save(update_fields=["status", "revoked_at", "updated_at"])
    return agent, key, until


async def delete(agent: Agent) -> None:
    await agent.delete()


def online(agent: Agent, settings) -> bool:
    last = agent.last_heartbeat_at
    return last is not None and now() - last <= timedelta(seconds=settings.offline_after_seconds)


def connection_state(agent: Agent, settings) -> str:
    """online, offline or never_connected: whether it is talking to GodEye, apart from its lifecycle status."""
    if agent.last_heartbeat_at is None and agent.last_seen_at is None:
        return "never_connected"
    return "online" if online(agent, settings) else "offline"


async def view(agent: Agent, settings, *, credentials: bool = False) -> dict[str, Any]:
    out = {
        "id": agent.id,
        "name": agent.name,
        "external_reference": agent.external_reference,
        "metadata": agent.metadata,
        "status": str(agent.status),
        "connection": connection_state(agent, settings),
        "version": agent.version,
        "hostname": agent.hostname,
        "created_at": iso(agent.created_at),
        "updated_at": iso(agent.updated_at),
        "activated_at": iso(agent.activated_at),
        "last_heartbeat_at": iso(agent.last_heartbeat_at),
        "last_seen_at": iso(agent.last_seen_at),
        "last_transmission_at": iso(agent.last_transmission_at),
        "revoked_at": iso(agent.revoked_at),
    }
    if credentials:
        rows = await AgentCredential.filter(agent_id=agent.id).order_by("-created_at").limit(20)
        out["credentials"] = [
            {
                "key_id": c.key_id,
                "created_at": iso(c.created_at),
                "last_used_at": iso(c.last_used_at),
                "expires_at": iso(c.expires_at),
                "revoked_at": iso(c.revoked_at),
                "active": c.revoked_at is None and (c.expires_at is None or c.expires_at > now()),
            }
            for c in rows
        ]
        out["open_alerts"] = await Alert.filter(agent_id=agent.id, status="open").count()
        out["login"] = login_view(agent)
    return out
