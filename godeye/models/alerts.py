"""Alerts the evaluator raises and resolves (an agent offline, an attack spike…). Nobus reads them; GodEye sends nothing out."""

from __future__ import annotations

from sillo.record import Model
from tortoise import fields


class Alert(Model):
    agent = fields.ForeignKeyField("models.Agent", related_name="alerts", on_delete=fields.CASCADE, null=True)
    #: The rule that raised it (agent_offline, attack_spike, …), one open alert per agent and rule
    rule = fields.CharField(max_length=64, db_index=True)
    #: info, warning or critical
    severity = fields.CharField(max_length=16)
    #: open or resolved
    status = fields.CharField(max_length=16, default="open", db_index=True)
    title = fields.CharField(max_length=255)
    details = fields.JSONField(default=dict)
    opened_at = fields.DatetimeField()
    last_seen_at = fields.DatetimeField()
    resolved_at = fields.DatetimeField(null=True)

    class Meta:
        table = "alerts"
        indexes = (("agent_id", "rule", "status"),)
