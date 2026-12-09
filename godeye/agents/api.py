"""Agent management for Nobus: /api/v1/agents. Every route here needs the management token."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from pydantic import BaseModel, Field
from sillo import Depend, HttpContext, Query, Router, created, no_content

from godeye.agents import service
from godeye.audit import service as audit
from godeye.core.auth import reader_of, require_agent_reader, settings_of
from godeye.core.clock import iso, now
from godeye.core.errors import ApiError
from godeye.core.paging import page_params, paged, range_params
from godeye.login import service as login
from godeye.models import Agent, AgentStatus, AuditEntry

router = Router(prefix="/api/v1/agents", tags=["agents"], dependencies=[Depend(require_agent_reader, get_context=True)])

STATUSES = [s.value for s in AgentStatus]


class AgentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200, description="What people call it", examples=["Shop WAF"])
    #: Nobus's own id for the deployment, opaque to GodEye
    external_reference: str | None = Field(
        default=None,
        max_length=200,
        description="Nobus's own id for the deployment, opaque to GodEye and searchable",
        examples=["nobus-deployment-123"],
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Anything Nobus wants to keep with it", examples=[{"plan": "pro"}]
    )


class AgentPatch(BaseModel):
    name: str | None = Field(
        default=None, min_length=1, max_length=200, description="A new name", examples=["Shop WAF"]
    )
    external_reference: str | None = Field(
        default=None, max_length=200, description="A new deployment reference", examples=["nobus-deployment-123"]
    )
    metadata: dict[str, Any] | None = Field(
        default=None, description="Replaces the metadata as a whole", examples=[{"plan": "business"}]
    )


class LoginIn(BaseModel):
    #: What clients sign in with: letters, digits and . _ @ -, kept in lower case
    username: str = Field(
        min_length=3,
        max_length=64,
        pattern=r"^[A-Za-z0-9._@-]+$",
        description="What clients sign in with: letters, digits and `. _ @ -`, kept in lower case, unique across agents",
        examples=["shop-waf"],
    )
    #: bcrypt reads at most 72 bytes
    password: str = Field(
        min_length=12,
        max_length=72,
        description="12 to 72 bytes, kept only as a bcrypt hash",
        examples=["correct horse battery"],
    )


class PasswordIn(BaseModel):
    #: The new password: 12 to 72 bytes (bcrypt reads at most 72)
    password: str = Field(
        min_length=12,
        max_length=72,
        description="The new password: 12 to 72 bytes, kept only as a bcrypt hash",
        examples=["a brand new password"],
    )


class RotateIn(BaseModel):
    #: Keep the old key working this long, so the new one can reach the agent first. 0 stops it at once.
    grace_seconds: int | None = Field(
        default=None,
        ge=0,
        le=7 * 24 * 3600,
        description="Keep the old keys working this long (up to 7 days). 0 stops them now; "
        "left out, GODEYE_ROTATION_GRACE_SECONDS applies",
        examples=[600],
    )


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
    # A read token sees the agent, not its keys or login.
    return await service.view(await service.get_agent(agent_id), settings_of(ctx), credentials=reader_of(ctx) is None)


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


@router.put(
    "/{agent_id}/login/",
    summary="Set the username and password clients sign in with to read this agent's data (ends earlier read tokens)",
    request_model=LoginIn,
)
async def set_login(ctx: HttpContext, agent_id: str, payload):
    if len(payload.password.encode()) > 72:
        raise ApiError(422, "password_too_long", "A password is at most 72 bytes.")
    agent = await login.set_login(await service.get_agent(agent_id), payload.username, payload.password)
    await audit.record(agent.id, "login", "login_set", ctx, username=agent.username)
    return await service.view(agent, settings_of(ctx), credentials=True)


@router.put(
    "/{agent_id}/login/password/",
    summary="Change only the password of the agent's login (ends every read token)",
    request_model=PasswordIn,
)
async def change_password(ctx: HttpContext, agent_id: str, payload):
    if len(payload.password.encode()) > 72:
        raise ApiError(422, "password_too_long", "A password is at most 72 bytes.")
    agent = await login.change_password(await service.get_agent(agent_id), payload.password)
    await audit.record(agent.id, "login", "password_changed", ctx, username=agent.username)
    return await service.view(agent, settings_of(ctx), credentials=True)


@router.delete("/{agent_id}/login/", summary="Remove the agent's username and password and end every read token")
async def remove_login(ctx: HttpContext, agent_id: str):
    agent = await login.remove_login(await service.get_agent(agent_id))
    await audit.record(agent.id, "login", "login_removed", ctx)
    return await service.view(agent, settings_of(ctx), credentials=True)
