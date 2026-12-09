"""The ways in: Nobus's management token, an agent's own key, and a read token. Nothing else is accepted, and they never mix.

The agent an ingest request speaks for is the one its key belongs to: nothing in the request body can change that.
A read token (from signing in with an agent's username and password) reads that one agent's data and nothing else: no other
agent, no changes, no audit log, no keys.
"""

from __future__ import annotations

from datetime import timedelta

from sillo import HttpContext

from godeye.audit import service as audit
from godeye.core import security
from godeye.core.clock import now
from godeye.core.errors import ApiError
from godeye.models import Agent, AgentAccessToken, AgentCredential, AgentStatus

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
    if security.token_id_of(given):
        raise ApiError(403, "forbidden", "A read token can't use the management API.")
    position = next((n for n, token in enumerate(tokens, 1) if security.same(given, token)), None)
    if position is None:
        raise ApiError(401, "unauthorized", "That management token isn't valid.", headers=CHALLENGE)
    # Which token acted, by its position in GODEYE_MANAGEMENT_TOKENS: the audit log names it, never the token itself.
    ctx.state.godeye_actor = f"management token {position}"


async def authenticate_token(ctx: HttpContext, given: str) -> Agent:
    """The agent a read token belongs to; 401 for an unknown, expired or revoked token or a revoked agent."""
    token_id = security.token_id_of(given)
    row = await AgentAccessToken.filter(token_id=token_id, revoked_at=None).select_related("agent").first()
    if row is None or not security.same(security.hash_key(given, settings_of(ctx).key_pepper), row.token_hash):
        raise ApiError(401, "unauthorized", "That read token isn't valid.", headers=CHALLENGE)
    moment = now()
    if row.expires_at <= moment:
        raise ApiError(401, "token_expired", "That read token has expired; sign in again.", headers=CHALLENGE)
    if row.agent.status == AgentStatus.REVOKED or row.agent.password_hash is None:
        raise ApiError(401, "unauthorized", "That read token isn't valid.", headers=CHALLENGE)
    if row.last_used_at is None or moment - row.last_used_at > TOUCH_EVERY:
        await AgentAccessToken.filter(id=row.id).update(last_used_at=moment)
    ctx.state.godeye_token_id = row.token_id
    return row.agent


def reader_of(ctx: HttpContext) -> Agent | None:
    """The agent a read token limits this request to, or None for the management token (every agent)."""
    return getattr(ctx.state, "godeye_reader", None)


async def require_reader(ctx: HttpContext) -> None:
    """Router dependency for analytics and alerts: the management token, or a read token (then limited to its agent)."""
    given = security.bearer(ctx.headers.get("authorization"))
    if given and security.token_id_of(given):
        ctx.state.godeye_reader = await authenticate_token(ctx, given)
        return
    await require_management(ctx)


#: Under /api/v1/agents/{id}/, what a read token may not see even for its own agent
NOT_FOR_READERS = {"audit"}


async def require_agent_reader(ctx: HttpContext) -> None:
    """Router dependency for /api/v1/agents: everything for the management token; for a read token, only GET requests
    about its own agent (the agent and its telemetry), never the list, changes, keys or the audit log."""
    given = security.bearer(ctx.headers.get("authorization"))
    if not (given and security.token_id_of(given)):
        await require_management(ctx)
        return
    agent = await authenticate_token(ctx, given)
    wanted = ctx.path_params.get("agent_id")
    section = ctx.url.path.rstrip("/").rsplit("/", 1)[-1]
    if ctx.method != "GET" or wanted is None or section in NOT_FOR_READERS:
        raise ApiError(403, "forbidden", "A read token only reads its own agent's data.")
    if wanted != agent.id:
        raise ApiError(403, "forbidden", "This read token belongs to another agent.")
    ctx.state.godeye_reader = agent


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
