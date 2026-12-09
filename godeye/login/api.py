"""Signing in to read one agent's data: /api/v1/auth. Nobus sets the username and password (PUT /api/v1/agents/{id}/login/)."""

from __future__ import annotations

from pydantic import BaseModel, Field
from sillo import Depend, HttpContext, Router, no_content

from godeye.core.auth import reader_of, require_reader, settings_of
from godeye.core.clock import iso, now
from godeye.core.errors import ApiError
from godeye.login import service
from godeye.models import AgentAccessToken

router = Router(prefix="/api/v1/auth", tags=["sign-in"])


class SignIn(BaseModel):
    username: str = Field(
        min_length=1, max_length=64, description="The agent's username (any case)", examples=["shop-waf"]
    )
    password: str = Field(min_length=1, max_length=72, description="Its password", examples=["correct horse battery"])


@router.post(
    "/token/",
    summary="Sign in with an agent's username and password; answers a read token for that agent",
    request_model=SignIn,
)
async def token(ctx: HttpContext, payload):
    settings = settings_of(ctx)
    client = ctx.client.host if ctx.client else None
    agent, raw, expires = await service.sign_in(settings, payload.username, payload.password, client)
    return {
        "access_token": raw,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "expires_at": iso(expires),
        "agent": {"id": agent.id, "name": agent.name},
    }


@router.get("/me/", summary="The agent this read token reads")
async def me(ctx: HttpContext, _=Depend(require_reader, get_context=True)):
    agent = reader_of(ctx)
    if agent is None:
        raise ApiError(400, "not_a_read_token", "This answers for read tokens; the management token reads every agent.")
    return {"agent": {"id": agent.id, "name": agent.name}, "username": agent.username}


@router.post("/logout/", summary="End this read token now")
async def logout(ctx: HttpContext, _=Depend(require_reader, get_context=True)):
    if reader_of(ctx) is None:
        raise ApiError(400, "not_a_read_token", "Only a read token can be ended here.")
    await AgentAccessToken.filter(token_id=ctx.state.godeye_token_id).update(revoked_at=now())
    return no_content()
