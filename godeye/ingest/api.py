"""What agents call: /api/v1/agent. Every route needs the agent's own key; the key decides which agent it is."""

from __future__ import annotations

from sillo import Depend, HttpContext, Router, json

from godeye.agents import service as agents
from godeye.core.auth import authenticate_agent, settings_of
from godeye.core.errors import body
from godeye.ingest import service
from godeye.ingest.schemas import BatchIn, HeartbeatIn


async def limit_body(ctx: HttpContext, call_next):
    """Refuse an oversized upload before reading it."""
    size = ctx.headers.get("content-length")
    limit = settings_of(ctx).max_body_bytes
    if size and size.isdigit() and int(size) > limit:
        return json(
            body(413, "payload_too_large", f"A request carries at most {limit} bytes; send smaller batches."),
            status_code=413,
        )
    return await call_next()


router = Router(prefix="/api/v1/agent", tags=["agent"], middleware=[limit_body])


@router.get("/me", summary="Who this key belongs to: the agent's connectivity check")
async def whoami(ctx: HttpContext, agent=Depend(authenticate_agent, get_context=True)):
    return {
        "id": agent.id,
        "name": agent.name,
        "status": str(agent.status),
        "connection": agents.connection_state(agent, settings_of(ctx)),
    }


@router.post("/heartbeat", summary="The agent is alive: its version, queue and collectors", request_model=HeartbeatIn)
async def heartbeat(ctx: HttpContext, beat, agent=Depend(authenticate_agent, get_context=True)):
    return await service.heartbeat(agent, beat)


@router.post("/telemetry", summary="A batch of telemetry; acknowledged only once durably stored", request_model=BatchIn)
async def telemetry(ctx: HttpContext, batch, agent=Depend(authenticate_agent, get_context=True)):
    return await service.ingest(agent, batch, settings_of(ctx))
