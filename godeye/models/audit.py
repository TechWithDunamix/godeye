"""Who changed what about an agent: management actions and the agent's own milestones. Kept after the agent is deleted."""

from __future__ import annotations

from tortoise import fields
from tortoise.models import Model


class AuditEntry(Model):
    """One change to an agent. Never holds a key or a token, only which management token acted (by its position)."""

    id = fields.BigIntField(primary_key=True)
    #: Not a foreign key, so the record of a deleted agent stays
    agent_id = fields.CharField(max_length=32, db_index=True)
    at = fields.DatetimeField(db_index=True)
    #: "management token 1", or "agent" for the agent's own milestones
    actor = fields.CharField(max_length=64)
    client_ip = fields.CharField(max_length=64, null=True)
    #: agent, key or status
    topic = fields.CharField(max_length=32)
    #: created, updated, activated, disabled, enabled, revoked, key_rotated, deleted
    action = fields.CharField(max_length=32)
    #: What changed, never a key or token
    details = fields.JSONField(default=dict)

    class Meta:
        table = "audit_entries"
        indexes = (("agent_id", "at"),)
