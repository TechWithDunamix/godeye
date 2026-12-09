"""Agents and their credentials.

One agent is one monitored WAF server. Nobus owns customers; GodEye only keeps an opaque ``external_reference`` that Nobus
chooses, never a foreign key into Nobus.
"""

from __future__ import annotations

from enum import StrEnum

from sillo.record import Model
from tortoise import fields


class AgentStatus(StrEnum):
    #: Created, not yet heard from.
    PENDING = "pending"
    #: Has authenticated at least once and may send telemetry.
    ACTIVE = "active"
    #: Temporarily refused (Nobus can enable it again), its credentials are kept.
    DISABLED = "disabled"
    #: Permanently refused: every credential revoked. Rotate a key to bring it back.
    REVOKED = "revoked"


class Agent(Model):
    id = fields.CharField(max_length=32, primary_key=True)
    name = fields.CharField(max_length=200)
    #: Nobus's own identifier for the deployment, opaque to GodEye
    external_reference = fields.CharField(max_length=200, null=True, db_index=True)
    metadata = fields.JSONField(default=dict)
    status = fields.CharEnumField(AgentStatus, default=AgentStatus.PENDING, max_length=16, db_index=True)
    #: Agent software version, as the agent reports it
    version = fields.CharField(max_length=64, null=True)
    hostname = fields.CharField(max_length=255, null=True)
    last_heartbeat_at = fields.DatetimeField(null=True)
    last_seen_at = fields.DatetimeField(null=True, db_index=True)
    last_transmission_at = fields.DatetimeField(null=True)
    #: The agent's own view of itself from its latest heartbeat (queue sizes, collector states)
    last_status = fields.JSONField(default=dict)
    activated_at = fields.DatetimeField(null=True)
    revoked_at = fields.DatetimeField(null=True)
    #: Sign-in for clients that read this agent's data (never the agent itself, which uses its key). Lower case, unique.
    username = fields.CharField(max_length=64, null=True, unique=True)
    #: bcrypt hash of the password. The password itself is never stored or returned
    password_hash = fields.CharField(max_length=255, null=True)
    password_set_at = fields.DatetimeField(null=True)
    #: Wrong passwords in a row, and reaching the limit locks sign-in for a while
    login_failures = fields.IntField(default=0, db_default=0)
    login_locked_until = fields.DatetimeField(null=True)

    class Meta:
        table = "agents"


class AgentCredential(Model):
    agent = fields.ForeignKeyField("models.Agent", related_name="credentials", on_delete=fields.CASCADE)
    #: The public part of the key, used to find the record before the hash is checked
    key_id = fields.CharField(max_length=32, unique=True)
    #: HMAC-SHA256 of the whole key under the server's pepper, the key itself is never stored
    key_hash = fields.CharField(max_length=128)
    last_used_at = fields.DatetimeField(null=True)
    expires_at = fields.DatetimeField(null=True)
    revoked_at = fields.DatetimeField(null=True, db_index=True)

    class Meta:
        table = "agent_credentials"


class AgentAccessToken(Model):
    """A read token issued by signing in with an agent's username and password. It reads that one agent's data, nothing else."""

    agent = fields.ForeignKeyField("models.Agent", related_name="access_tokens", on_delete=fields.CASCADE)
    #: The public part of the token, used to find the record before the hash is checked
    token_id = fields.CharField(max_length=32, unique=True)
    #: HMAC-SHA256 of the whole token under the server's pepper, the token itself is never stored
    token_hash = fields.CharField(max_length=128)
    expires_at = fields.DatetimeField(db_index=True)
    revoked_at = fields.DatetimeField(null=True)
    last_used_at = fields.DatetimeField(null=True)
    #: Where the sign-in came from
    client_ip = fields.CharField(max_length=64, null=True)

    class Meta:
        table = "agent_access_tokens"
