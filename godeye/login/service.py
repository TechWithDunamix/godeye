"""Signing in with an agent's username and password, and what Nobus does to that login.

The username and password belong to the people (or programs) that read one agent's data. Signing in gives a read token that
expires; changing or removing the password ends every token issued with the old one.
"""

from __future__ import annotations

from datetime import timedelta

from sillo.helpers.concurrency import run_in_threadpool
from sillo.record import transaction

from godeye.core import security
from godeye.core.clock import iso, now
from godeye.core.errors import ApiError
from godeye.models import Agent, AgentAccessToken, AgentStatus


def normalise(username: str) -> str:
    return username.strip().lower()


async def set_login(agent: Agent, username: str, password: str) -> Agent:
    username = normalise(username)
    taken = await Agent.filter(username=username).exclude(id=agent.id).exists()
    if taken:
        raise ApiError(409, "username_taken", f"Another agent already signs in as {username}.")
    hashed = await run_in_threadpool(security.hash_password, password)
    async with transaction():
        agent.username, agent.password_hash, agent.password_set_at = username, hashed, now()
        agent.login_failures, agent.login_locked_until = 0, None
        await agent.save(
            update_fields=[
                "username",
                "password_hash",
                "password_set_at",
                "login_failures",
                "login_locked_until",
                "updated_at",
            ]
        )
        await end_sessions(agent)
    return agent


async def change_password(agent: Agent, password: str) -> Agent:
    """A new password for the agent's existing login. The username stays, every read token ends and a lockout clears."""
    if agent.password_hash is None:
        raise ApiError(409, "no_login", "This agent has no login yet; set one with PUT /api/v1/agents/{id}/login/.")
    hashed = await run_in_threadpool(security.hash_password, password)
    async with transaction():
        agent.password_hash, agent.password_set_at = hashed, now()
        agent.login_failures, agent.login_locked_until = 0, None
        await agent.save(
            update_fields=["password_hash", "password_set_at", "login_failures", "login_locked_until", "updated_at"]
        )
        await end_sessions(agent)
    return agent


async def remove_login(agent: Agent) -> Agent:
    async with transaction():
        agent.username = agent.password_hash = agent.password_set_at = agent.login_locked_until = None
        agent.login_failures = 0
        await agent.save(
            update_fields=[
                "username",
                "password_hash",
                "password_set_at",
                "login_failures",
                "login_locked_until",
                "updated_at",
            ]
        )
        await end_sessions(agent)
    return agent


async def end_sessions(agent: Agent) -> int:
    return await AgentAccessToken.filter(agent_id=agent.id, revoked_at=None).update(revoked_at=now())


async def sign_in(settings, username: str, password: str, client_ip: str | None) -> tuple[Agent, str, object]:
    """A read token for the agent that signs in as *username*. Every failure looks the same, apart from a locked login."""
    agent = await Agent.get_or_none(username=normalise(username))
    moment = now()
    if agent is not None and agent.login_locked_until is not None and agent.login_locked_until > moment:
        raise ApiError(
            429,
            "login_locked",
            "Too many wrong passwords; try again later.",
            details={"retry_at": iso(agent.login_locked_until)},
            headers={"Retry-After": str(int((agent.login_locked_until - moment).total_seconds()) + 1)},
        )
    good = await run_in_threadpool(security.check_password, password, agent.password_hash if agent else None)
    if not good:
        if agent is not None:
            failures = agent.login_failures + 1
            locked = (
                moment + timedelta(minutes=settings.login_lock_minutes)
                if failures >= settings.login_max_failures
                else None
            )
            await Agent.filter(id=agent.id).update(
                login_failures=0 if locked else failures, login_locked_until=locked or agent.login_locked_until
            )
        raise ApiError(401, "invalid_login", "Wrong username or password.")
    if agent.status == AgentStatus.REVOKED:
        raise ApiError(403, "agent_revoked", "This agent has been revoked.")
    token, token_id = security.new_token()
    expires = moment + timedelta(minutes=settings.access_token_minutes)
    await AgentAccessToken.create(
        agent=agent,
        token_id=token_id,
        token_hash=security.hash_key(token, settings.key_pepper),
        expires_at=expires,
        client_ip=client_ip,
    )
    if agent.login_failures or agent.login_locked_until:
        await Agent.filter(id=agent.id).update(login_failures=0, login_locked_until=None)
    return agent, token, expires


def login_view(agent: Agent) -> dict | None:
    if agent.password_hash is None:
        return None
    return {
        "username": agent.username,
        "password_set_at": iso(agent.password_set_at),
        "locked_until": iso(agent.login_locked_until)
        if agent.login_locked_until and agent.login_locked_until > now()
        else None,
    }
