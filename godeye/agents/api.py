"""Agent management for Nobus: /api/v1/agents. Every route here needs the management token."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from pydantic import BaseModel, Field
from sillo import Depend, HttpContext, Query, Router, created, no_content

from godeye.agents import service
from godeye.audit import service as audit
from godeye.core.auth import require_management, settings_of
from godeye.core.clock import iso, now
from godeye.core.paging import page_params, paged, range_params
from godeye.models import Agent, AgentStatus, AuditEntry

router = Router(prefix="/api/v1/agents", tags=["agents"], dependencies=[Depend(require_management, get_context=True)])

STATUSES = [s.value for s in AgentStatus]


class AgentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    #: Nobus's own id for the deployment, opaque to GodEye
    external_reference: str | None = Field(default=None, max_length=200)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    external_reference: str | None = Field(default=None, max_length=200)
    metadata: dict[str, Any] | None = None


class RotateIn(BaseModel):
    #: Keep the old key working this long, so the new one can reach the agent first. 0 stops it at once.
    grace_seconds: int | None = Field(default=None, ge=0, le=7 * 24 * 3600)


@router.post("/", summary="Create an agent and its first key (shown once)", request_model=AgentIn)
async def create_agent(ctx: HttpContext, payload):
    settings = settings_of(ctx)
    agent, key = await service.create(
        settings,
        name=payload.name,
        external_reference=payload.external_reference,
        metadata=payload.metadata,
    )
    await audit.record(agent.id, "agent", "created", ctx, name=agent.name, external_reference=agent.external_reference)
    return created({**await service.view(agent, settings), "api_key": key})


@router.get("/", summary="Agents, newest first, filtered by status, connection, external reference or name")
async def list_agents(
    ctx: HttpContext,
    paging=Depend(page_params),
    status=Query(None, type=str, pattern="^(" + "|".join(STATUSES) + ")$"),
    connection=Query(None, type=str, pattern="^(online|offline|never_connected)$"),
    external_reference=Query(None, type=str, max_length=200),
    q=Query(None, type=str, max_length=200),
):
    settings = settings_of(ctx)
    rows = Agent.all().order_by("-created_at")
    if status:
        rows = rows.filter(status=status)
    if external_reference:
        rows = rows.filter(external_reference=external_reference)
    if q:
        rows = rows.filter(name__icontains=q)
    if connection:
        cutoff = now() - timedelta(seconds=settings.offline_after_seconds)
        if connection == "online":
            rows = rows.filter(last_heartbeat_at__gte=cutoff)
        elif connection == "offline":
            rows = rows.filter(last_heartbeat_at__lt=cutoff)
        else:
            rows = rows.filter(last_heartbeat_at=None, last_seen_at=None)
    page = await paged(rows, paging, lambda a: a)
    page["data"] = [await service.view(a, settings) for a in page["data"]]
    return page


@router.get("/{agent_id}/", summary="One agent, with its keys (ids only) and open alerts")
async def get_agent(ctx: HttpContext, agent_id: str):
    return await service.view(await service.get_agent(agent_id), settings_of(ctx), credentials=True)


@router.patch(
    "/{agent_id}/", summary="Change an agent's name, external reference or metadata", request_model=AgentPatch
)
async def update_agent(ctx: HttpContext, agent_id: str, payload):
    changes = payload.model_dump(exclude_unset=True)
    agent = await service.update(await service.get_agent(agent_id), changes)
    await audit.record(agent.id, "agent", "updated", ctx, changed=sorted(changes))
    return await service.view(agent, settings_of(ctx))


@router.delete("/{agent_id}/", summary="Delete an agent, its keys and all its telemetry")
async def delete_agent(ctx: HttpContext, agent_id: str):
    agent = await service.get_agent(agent_id)
    await service.delete(agent)
    await audit.record(agent_id, "agent", "deleted", ctx, name=agent.name)
    return no_content()


@router.post(
    "/{agent_id}/rotate-key/",
    summary="Issue a new key; the old ones stop now or after a grace period",
    request_model=RotateIn,
)
async def rotate_key(ctx: HttpContext, agent_id: str, payload):
    settings = settings_of(ctx)
    agent, key, until = await service.rotate(await service.get_agent(agent_id), settings, payload.grace_seconds)
    await audit.record(agent.id, "key", "key_rotated", ctx, previous_keys_valid_until=iso(until))
    return {**await service.view(agent, settings), "api_key": key, "previous_keys_valid_until": iso(until)}


@router.post("/{agent_id}/revoke/", summary="Revoke every key of an agent at once")
async def revoke_agent(ctx: HttpContext, agent_id: str):
    agent = await service.revoke(await service.get_agent(agent_id))
    await audit.record(agent.id, "key", "revoked", ctx)
    return await service.view(agent, settings_of(ctx))


@router.post("/{agent_id}/disable/", summary="Refuse the agent's telemetry until enabled again (its keys are kept)")
async def disable_agent(ctx: HttpContext, agent_id: str):
    agent = await service.set_status(await service.get_agent(agent_id), AgentStatus.DISABLED)
    await audit.record(agent.id, "status", "disabled", ctx)
    return await service.view(agent, settings_of(ctx))


@router.post("/{agent_id}/enable/", summary="Accept a disabled agent's telemetry again")
async def enable_agent(ctx: HttpContext, agent_id: str):
    agent = await service.set_status(await service.get_agent(agent_id), AgentStatus.ACTIVE)
    await audit.record(agent.id, "status", "enabled", ctx)
    return await service.view(agent, settings_of(ctx))


@router.get("/{agent_id}/audit/", summary="Who changed what about the agent, newest first (kept after it's deleted)")
async def agent_audit(ctx: HttpContext, agent_id: str, window=Depend(range_params), paging=Depend(page_params)):
    start, end = window
    rows = AuditEntry.filter(agent_id=agent_id, at__gte=start, at__lte=end).order_by("-at", "-id")
    return await paged(rows, paging, audit.view)
