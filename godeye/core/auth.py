"""The two ways in: Nobus's management token, and an agent's own key. Nothing else is accepted, and they never mix.

The agent an ingest request speaks for is the one its key belongs to: nothing in the request body can change that.
"""

from __future__ import annotations

from datetime import timedelta

from sillo import HttpContext

from godeye.audit import service as audit
from godeye.core import security
from godeye.core.clock import now
from godeye.core.errors import ApiError
from godeye.models import Agent, AgentCredential, AgentStatus

CHALLENGE = {"WWW-Authenticate": "Bearer"}
#: last_used_at is written at most this often per key (not on every telemetry request)
TOUCH_EVERY = timedelta(seconds=60)


def settings_of(ctx: HttpContext):
    return ctx.base_app.state["godeye.settings"]


async def require_management(ctx: HttpContext) -> None:
    """Router dependency for every management and retrieval route."""
    given = security.bearer(ctx.headers.get("authorization"))
    tokens = settings_of(ctx).tokens()
    if not tokens:
        raise ApiError(503, "management_disabled", "No management token is configured on this GodEye.")
    if not given:
        raise ApiError(401, "unauthorized", "Send the management token as a Bearer token.", headers=CHALLENGE)
    if security.key_id_of(given):
        raise ApiError(403, "forbidden", "An agent key can't use the management API.")
    position = next((n for n, token in enumerate(tokens, 1) if security.same(given, token)), None)
    if position is None:
        raise ApiError(401, "unauthorized", "That management token isn't valid.", headers=CHALLENGE)
    # Which token acted, by its position in GODEYE_MANAGEMENT_TOKENS: the audit log names it, never the token itself.
    ctx.state.godeye_actor = f"management token {position}"


async def authenticate_agent(ctx: HttpContext) -> Agent:
    """The agent behind the request's key; 401 for a missing, unknown, expired or revoked key, 403 for a disabled agent."""
    given = security.bearer(ctx.headers.get("authorization"))
    key_id = security.key_id_of(given or "")
    if not key_id:
        raise ApiError(401, "unauthorized", "Send the agent key as a Bearer token.", headers=CHALLENGE)
    credential = await AgentCredential.filter(key_id=key_id, revoked_at=None).select_related("agent").first()
    settings = settings_of(ctx)
    if credential is None or not security.same(security.hash_key(given, settings.key_pepper), credential.key_hash):
        raise ApiError(401, "unauthorized", "That agent key isn't valid.", headers=CHALLENGE)
    moment = now()
    if credential.expires_at is not None and credential.expires_at <= moment:
        raise ApiError(401, "key_expired", "That agent key has expired.", headers=CHALLENGE)
    agent = credential.agent
    if agent.status == AgentStatus.REVOKED:
        raise ApiError(401, "unauthorized", "That agent key isn't valid.", headers=CHALLENGE)
    if agent.status == AgentStatus.DISABLED:
        raise ApiError(403, "agent_disabled", "This agent is disabled.")
    if credential.last_used_at is None or moment - credential.last_used_at > TOUCH_EVERY:
        await AgentCredential.filter(id=credential.id).update(last_used_at=moment)
    updates = {"last_seen_at": moment}
    first_contact = agent.status == AgentStatus.PENDING
    if first_contact:
        updates.update(status=AgentStatus.ACTIVE, activated_at=moment)
    await Agent.filter(id=agent.id).update(**updates)
    for key, value in updates.items():
        setattr(agent, key, value)
    if first_contact:
        client = ctx.client.host if ctx.client else None
        await audit.record(agent.id, "status", "activated", None, key_id=key_id, from_ip=client)
    return agent
